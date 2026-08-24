from __future__ import annotations

import os
import subprocess
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from flask import Flask, abort, render_template_string, request
from lxml import etree as ET


app = Flask(__name__)

PUBLIC_URL = os.environ.get("ADFS_PUBLIC_URL", "http://localhost:8081").rstrip("/")
ISSUER = os.environ.get("ADFS_PUBLIC_URL", "http://localhost:8081").rstrip("/")+"/adfs/services/trust"
AUDIENCE = os.environ.get("ADFS_AUDIENCE", "http://localhost/")

# Test-only sample accounts.  These wont be there in the real version
USERS = {
    "reader": {
        "password": "reader-dev-password", 
        "groups": ["NewsBoard-Users"]
    },
    "editor": {
        "password": "editor-dev-password",
        "groups": ["NewsBoard-Users", "NewsBoard-Editors"],
    },
    "admin": {á
        "password": "admin-dev-password",
        "groups": ["NewsBoard-Users", "NewsBoard-Editors", "NewsBoard-Admins"],
    },
}

USERS.update({
    "john.doe@brunnerne.local": {
        "password": "Summer2026!",
        "groups": ["NewsBoard-Users"]
    }
})

SAML = "urn:oasis:names:tc:SAML:1.0:assertion"
DS = "http://www.w3.org/2000/09/xmldsig#"
WS_TRUST = "http://schemas.xmlsoap.org/ws/2005/02/trust"
CLAIMS = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims"
GROUPS_CLAIM = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"

KEY_PATH = Path("/var/lib/adfs-mock/adfs-mock-key.pem")
CERT_PATH = Path("/var/lib/adfs-mock/adfs-mock-cert.pem")


def xml(tag: str, text: str | None = None, **attributes: str) -> ET.Element:
    element = ET.Element(tag, attributes)
    element.text = text
    return element


def timestamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_signing_certificate() -> None:
    if KEY_PATH.exists() and CERT_PATH.exists():
        return
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(KEY_PATH),
            "-out",
            str(CERT_PATH),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=adfs-mock",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def certificate_body() -> str:
    return "".join(
        line.strip()
        for line in CERT_PATH.read_text().splitlines()
        if not line.startswith("---")
    )


def add_claim(statement: ET.Element, claim_type: str, value: str) -> None:
    attribute = ET.SubElement(
        statement,
        f"{{{SAML}}}Attribute",
        {"AttributeName": claim_type, "AttributeNamespace": CLAIMS},
    )
    ET.SubElement(attribute, f"{{{SAML}}}AttributeValue").text = value


def sign_assertion(assertion: ET.Element) -> ET.Element:
    """Sign a SAML 1.1 assertion with xmlsec's interoperable XMLDSIG output."""
    signature = ET.SubElement(assertion, f"{{{DS}}}Signature", nsmap={"ds": DS})
    signed_info = ET.SubElement(signature, f"{{{DS}}}SignedInfo")
    ET.SubElement(
        signed_info,
        f"{{{DS}}}CanonicalizationMethod",
        {"Algorithm": "http://www.w3.org/2001/10/xml-exc-c14n#"},
    )
    ET.SubElement(
        signed_info,
        f"{{{DS}}}SignatureMethod",
        {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"},
    )
    reference = ET.SubElement(
        signed_info,
        f"{{{DS}}}Reference",
        {"URI": "#" + assertion.get("AssertionID")},
    )
    transforms = ET.SubElement(reference, f"{{{DS}}}Transforms")
    ET.SubElement(
        transforms,
        f"{{{DS}}}Transform",
        {"Algorithm": "http://www.w3.org/2000/09/xmldsig#enveloped-signature"},
    )
    ET.SubElement(
        transforms,
        f"{{{DS}}}Transform",
        {"Algorithm": "http://www.w3.org/2001/10/xml-exc-c14n#"},
    )
    ET.SubElement(
        reference,
        f"{{{DS}}}DigestMethod",
        {"Algorithm": "http://www.w3.org/2001/04/xmlenc#sha256"},
    )
    ET.SubElement(reference, f"{{{DS}}}DigestValue")
    ET.SubElement(signature, f"{{{DS}}}SignatureValue")
    key_info = ET.SubElement(signature, f"{{{DS}}}KeyInfo")
    x509_data = ET.SubElement(key_info, f"{{{DS}}}X509Data")
    ET.SubElement(x509_data, f"{{{DS}}}X509Certificate")

    assertion.remove(signature)
    assertion.insert(0, signature)
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "assertion.xml"
        result = Path(directory) / "signed-assertion.xml"
        source.write_bytes(ET.tostring(assertion, encoding="utf-8", xml_declaration=True))
        subprocess.run(
            [
                "xmlsec1",
                "--sign",
                "--privkey-pem",
                str(KEY_PATH) + "," + str(CERT_PATH),
                "--id-attr:AssertionID",
                "Assertion",
                "--output",
                str(result),
                str(source),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        return ET.parse(str(result)).getroot()


def saml_response(username: str, groups: list[str]) -> str:
    now = datetime.now(UTC).replace(microsecond=0)
    expires = now + timedelta(minutes=5)
    assertion = xml(
        f"{{{SAML}}}Assertion",
        MajorVersion="1",
        MinorVersion="1",
        AssertionID="_" + uuid.uuid4().hex,
        Issuer=ISSUER,
        IssueInstant=timestamp(now),
    )
    conditions = ET.SubElement(
        assertion,
        f"{{{SAML}}}Conditions",
        {"NotBefore": timestamp(now - timedelta(minutes=1)), "NotOnOrAfter": timestamp(expires)},
    )
    restriction = ET.SubElement(conditions, f"{{{SAML}}}AudienceRestrictionCondition")
    ET.SubElement(restriction, f"{{{SAML}}}Audience").text = AUDIENCE

    subject = ET.Element(f"{{{SAML}}}Subject")
    ET.SubElement(
        subject,
        f"{{{SAML}}}NameIdentifier",
        {"Format": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"},
    ).text = username
    confirmation = ET.SubElement(subject, f"{{{SAML}}}SubjectConfirmation")
    ET.SubElement(confirmation, f"{{{SAML}}}ConfirmationMethod").text = (
        "urn:oasis:names:tc:SAML:1.0:cm:bearer"
    )
    authentication = ET.SubElement(
        assertion,
        f"{{{SAML}}}AuthenticationStatement",
        {
            "AuthenticationMethod": "urn:oasis:names:tc:SAML:1.0:am:password",
            "AuthenticationInstant": timestamp(now),
        },
    )
    authentication.append(subject)
    attributes = ET.SubElement(assertion, f"{{{SAML}}}AttributeStatement")
    attributes.append(ET.fromstring(ET.tostring(subject)))
    add_claim(attributes, "name", username)
    for group in groups:
        add_claim(attributes, GROUPS_CLAIM, group)

    signed = sign_assertion(assertion)

    response = xml(f"{{{WS_TRUST}}}RequestSecurityTokenResponse")
    token = ET.SubElement(response, f"{{{WS_TRUST}}}RequestedSecurityToken")
    token.append(signed)
    ET.SubElement(response, f"{{{WS_TRUST}}}TokenType").text = (
        "urn:oasis:names:tc:SAML:1.0:assertion"
    )
    ET.SubElement(response, f"{{{WS_TRUST}}}Lifetime").extend(
        [
            xml(f"{{{WS_TRUST}}}Created", timestamp(now)),
            xml(f"{{{WS_TRUST}}}Expires", timestamp(expires)),
        ]
    )
    return ET.tostring(response, encoding="unicode")


LOGIN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#fff;color:#333;font:15px "Segoe UI",Arial,sans-serif}.shell{min-height:100vh;display:grid;grid-template-columns:minmax(280px,1fr) minmax(400px,45%)}.welcome{background:linear-gradient(145deg,#124a78,#0d395f);color:#fff;padding:9vh 9vw;display:flex;flex-direction:column;justify-content:center}.welcome h1{font-size:34px;font-weight:300;letter-spacing:.2px;margin:0 0 18px}.welcome p{max-width:420px;margin:0;color:#d9e7f1;font-size:17px;line-height:1.6}.welcome:after{content:"";width:58px;border-top:2px solid #86bbdd;margin-top:30px}.login{display:flex;align-items:center;padding:52px clamp(42px,8vw,110px);background:#fff}.panel{width:100%;max-width:390px;margin:0 auto}.identity{color:#666;font-size:18px;font-weight:300;margin:0 0 34px}.identity span{display:block;font-size:12px;letter-spacing:1.1px;text-transform:uppercase;color:#2f6d9f;margin-bottom:8px}.panel h2{font-size:27px;font-weight:300;margin:0 0 10px;color:#333}.intro{margin:0 0 28px;color:#666;line-height:1.55}.error{background:#fdf1f1;border-left:3px solid #c93535;color:#9c2323;padding:10px 12px;margin:0 0 18px;font-size:13px}label{display:block;color:#555;font-size:13px;margin:0 0 20px}input[type=text],input[type=password]{display:block;width:100%;height:39px;margin-top:7px;padding:8px;border:1px solid #aaa;border-radius:0;background:#fff;color:#333;font:16px "Segoe UI",Arial,sans-serif;outline:none}input:focus{border-color:#2f78ac;box-shadow:0 0 0 1px #2f78ac}.actions{display:flex;justify-content:flex-end;margin-top:28px}button{min-width:112px;padding:10px 20px;border:1px solid #1e6da1;border-radius:0;background:#2f78ac;color:#fff;font:15px "Segoe UI",Arial,sans-serif;cursor:pointer}button:hover{background:#23648f}.test-note{margin:42px 0 0;padding-top:18px;border-top:1px solid #ddd;color:#888;font-size:12px}@media(max-width:720px){.shell{display:block}.welcome{min-height:210px;padding:46px 32px}.welcome h1{font-size:28px}.login{min-height:calc(100vh - 210px);padding:45px 32px}}
</style></head><body><div class="shell"><section class="welcome"><h1>Welcome</h1><p>Access secure Brunnerne services using your organization account.</p></section><main class="login"><div class="panel"><p class="identity"><span>Brunnerne Inc.</span>Federation Services</p><h2>Sign in</h2><p class="intro">Use your Brunnerne account to continue to The Office Bulletin.</p>
{% if error %}<div class="error" role="alert">{{ error }}</div>{% endif %}
<form method="post"><input type="hidden" name="wreply" value="{{ wreply }}"><input type="hidden" name="wctx" value="{{ wctx }}"><input type="hidden" name="wtrealm" value="{{ wtrealm }}">
<label>Username<input type="text" name="username" autocomplete="username" autofocus required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><div class="actions"><button type="submit">Sign in</button></div></form><p class="test-note">Identity provider</p></div></main></div></body></html>"""

@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/FederationMetadata/2007-06/FederationMetadata.xml")
def metadata():
    document = f'''<?xml version="1.0" encoding="utf-8"?>
<EntityDescriptor entityID="{ISSUER}" xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
 xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706"
 xmlns:wsa="http://www.w3.org/2005/08/addressing"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
 xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <RoleDescriptor xsi:type="fed:SecurityTokenServiceType" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706">
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate_body()}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <fed:PassiveRequestorEndpoint><wsa:EndpointReference><wsa:Address>{PUBLIC_URL}/adfs/ls/</wsa:Address></wsa:EndpointReference></fed:PassiveRequestorEndpoint>
  </RoleDescriptor>
</EntityDescriptor>'''
    return app.response_class(document, mimetype="application/xml")


@app.route("/adfs/ls/", methods=["GET", "POST"])
def sign_in():
    values = request.values
    wreply = values.get("wreply") or values.get("wtrealm", "")
    if values.get("wa") != "wsignin1.0":
        abort(400, "A valid WS-Federation wreply is required.")
    if request.method == "GET":
        return render_template_string(
            LOGIN_PAGE, wreply=wreply, wctx=values.get("wctx", ""), wtrealm=values.get("wtrealm", ""), error=""
        )

    user = USERS.get(values.get("username", ""))
    if user is None or user["password"] != values.get("password"):
        return render_template_string(
            LOGIN_PAGE, wreply=wreply, wctx=values.get("wctx", ""), wtrealm=values.get("wtrealm", ""), error="Invalid username or password."
        ), 401
    wresult = saml_response(values["username"], user["groups"])
    return app.response_class(
        "<!doctype html><form id=\"wsfed\" method=\"post\" action=\"{action}\"><input type=\"hidden\" name=\"wa\" value=\"wsignin1.0\"><input type=\"hidden\" name=\"wctx\" value=\"{wctx}\"><input type=\"hidden\" name=\"wresult\" value=\"{wresult}\"></form><script>document.getElementById('wsfed').submit()</script>".format(
            action=escape_html(wreply), wctx=escape_html(values.get("wctx", "")), wresult=escape_html(wresult)
        ),
        mimetype="text/html",
    )


def escape_html(value: str) -> str:
    return value.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;")


if __name__ == "__main__":
    ensure_signing_certificate()
    app.run(host="0.0.0.0", port=8081)
