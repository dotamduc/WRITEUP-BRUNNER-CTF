// Dress rehearsal: replicate EXACT production path on real Wilson 5.3.0 DLLs (Katana 4.2.2 nuspec deps).
// Path: WsFederationMessage.GetToken() -> CanReadToken -> AdfsSignatureValidator.Validate (VERBATIM from Startup.cs)
//       -> ValidateToken (issuer/audience/lifetime/claims) -> role checks (NewsBoardRoles logic).
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using Microsoft.IdentityModel.Protocols.WsFederation;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Saml;

static class Dress
{
    static int Main(string[] args)
    {
        string issuer   = "https://adfs-technical-debt-a5c23b341b7bcd8e-global.challs.brunnerne.xyz/adfs/services/trust";
        string audience = "https://web-technical-debt-a5c23b341b7bcd8e-global.challs.brunnerne.xyz";

        string wresult = File.ReadAllText(args[0]);
        Console.WriteLine("[*] wresult len=" + wresult.Length);

        // === Production path 1: Katana handler line 269 ===
        var msg = new WsFederationMessage { Wa = "wsignin1.0", Wresult = wresult };
        string token = msg.GetToken();
        Console.WriteLine("[1] GetToken OK: " + token.Length + " chars");
        Console.WriteLine("    head: " + token.Substring(0, Math.Min(70, token.Length)));

        // === Production path 2: handler loop CanReadToken ===
        var handler = new SamlSecurityTokenHandler();
        if (!handler.CanReadToken(token)) { Console.WriteLine("[-] FATAL: CanReadToken false"); return 1; }
        Console.WriteLine("[2] CanReadToken OK");

        // === Production path 3: ValidateToken with Startup.cs TokenValidationParameters ===
        var tvp = new TokenValidationParameters
        {
            ValidAudience = audience,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidateIssuer = true,
            ValidateIssuerSigningKey = true,
            RoleClaimType = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            SignatureValidator = AdfsSignatureValidator.Validate,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromMinutes(2),
            IssuerSigningKeys = new List<SecurityKey> { new X509SecurityKey(new X509Certificate2("/tmp/adfs_cert.pem")) }
        };

        ClaimsPrincipal principal = handler.ValidateToken(token, tvp, out SecurityToken validated);
        Console.WriteLine("[3] ValidateToken OK");
        foreach (var id in principal.Identities)
            foreach (var c in id.Claims)
                Console.WriteLine("    CLAIM: " + c.Type + " = " + c.Value);

        bool inRole = principal.IsInRole("NewsBoard-Admins");
        string claimType = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";
        string samlClaimType = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/" + claimType;
        bool groupClaim = principal.Claims.Any(c =>
            (string.Equals(c.Type, claimType, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(c.Type, samlClaimType, StringComparison.OrdinalIgnoreCase)) &&
            string.Equals(c.Value, "NewsBoard-Admins", StringComparison.OrdinalIgnoreCase));
        Console.WriteLine("[4] IsInRole(NewsBoard-Admins)      = " + inRole);
        Console.WriteLine("[4] IsConfiguredGroupClaim(Admins)  = " + groupClaim);
        Console.WriteLine(inRole || groupClaim ? "[++] DRESS REHEARSAL: ADMIN ACHIEVED" : "[--] NOT ADMIN");
        return 0;
    }
}

// === VERBATIM from NewsBoard/Startup.cs ===
internal static class AdfsSignatureValidator
{
    public static SecurityToken Validate(string token, TokenValidationParameters parameters)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(token);
        var signature = document.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")
            .OfType<XmlElement>()
            .SingleOrDefault();
        if (signature == null) throw new SecurityTokenInvalidSignatureException("The SAML assertion is unsigned.");

        var signedXml = new SamlSignedXml(document);
        signedXml.LoadXml(signature);
        var keys = parameters.IssuerSigningKeys.OfType<X509SecurityKey>().ToList();
        foreach (var key in keys)
        {
            if (!signedXml.CheckSignature(key.Certificate, true)) continue;

            var samlToken = new Microsoft.IdentityModel.Tokens.Saml.SamlSecurityTokenHandler().ReadSamlToken(token);
            samlToken.SigningKey = key;
            return samlToken;
        }
        throw new SecurityTokenInvalidSignatureException("The SAML assertion signature is invalid.");
    }

    private sealed class SamlSignedXml : SignedXml
    {
        public SamlSignedXml(XmlDocument document) : base(document) { }

        public override XmlElement GetIdElement(XmlDocument document, string idValue)
        {
            var element = base.GetIdElement(document, idValue);
            if (element != null) return element;
            return document.SelectSingleNode("//*[@AssertionID='" + idValue.Replace("'", "&apos;") + "']") as XmlElement;
        }
    }
}
