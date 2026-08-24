using System;
using System.Configuration;
using System.IO;
using System.Linq;
using System.Security.Cryptography.Xml;
using System.Web.Security;
using System.Xml;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.WsFederation;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Owin;
using Microsoft.Owin.Extensions;
using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Cookies;
using Microsoft.Owin.Security.DataHandler.Serializer;
using Microsoft.Owin.Security.WsFederation;
using Owin;

[assembly: OwinStartup(typeof(InternalNewsBoard.Startup))]

namespace InternalNewsBoard
{
    public sealed class Startup
    {
        public void Configuration(IAppBuilder app)
        {
            var metadataAddress = RequiredSetting("Adfs:MetadataAddress");
            var authority = Environment.GetEnvironmentVariable("ADFS_PUBLIC_URL")+"/adfs";
            var realm = Environment.GetEnvironmentVariable("ADFS_AUDIENCE");
            var issuer = RequiredSetting("Adfs:Issuer");
            bool allowHttp;
            var allowHttpMetadata = bool.TryParse(ConfigurationManager.AppSettings["Adfs:AllowHttpMetadata"], out allowHttp) && allowHttp;

            app.SetDefaultSignInAsAuthenticationType(CookieAuthenticationDefaults.AuthenticationType);
            app.UseCookieAuthentication(new CookieAuthenticationOptions
            {
                AuthenticationType = CookieAuthenticationDefaults.AuthenticationType,
                CookieHttpOnly = true,
                CookieSecure = CookieSecureSetting(),
                SlidingExpiration = true,
                ExpireTimeSpan = TimeSpan.FromHours(8)
            });

            var stateDataFormat = new WsFederationStateDataFormat();
            WsFederationChallenge.Configure(authority, realm, stateDataFormat);

            app.UseWsFederationAuthentication(new WsFederationAuthenticationOptions
            {
                MetadataAddress = metadataAddress,
                ConfigurationManager = new ConfigurationManager<WsFederationConfiguration>(
                    metadataAddress,
                    new WsFederationConfigurationRetriever(),
                    new HttpDocumentRetriever { RequireHttps = !allowHttpMetadata }),
                Wtrealm = realm,
                StateDataFormat = stateDataFormat,
                SignInAsAuthenticationType = CookieAuthenticationDefaults.AuthenticationType,
                TokenValidationParameters = new TokenValidationParameters
                {
                    ValidAudience = realm,
                    ValidIssuer = issuer,
                    ValidateAudience = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    RoleClaimType = RequiredSetting("Adfs:RoleClaimType"),
                    SignatureValidator = AdfsSignatureValidator.Validate,
                    ValidateLifetime = true,
                    RequireExpirationTime = true,
                    ClockSkew = TimeSpan.FromMinutes(2)
                }
            });
            app.UseStageMarker(PipelineStage.Authenticate);
        }

        private static string RequiredSetting(string key)
        {
            var value = ConfigurationManager.AppSettings[key];
            if (string.IsNullOrWhiteSpace(value) || value.IndexOf("company.com", StringComparison.OrdinalIgnoreCase) >= 0)
                throw new ConfigurationErrorsException("Set the " + key + " application setting to the tenant's ADFS value before starting Newsboard.");
            return value;
        }

        private static CookieSecureOption CookieSecureSetting()
        {
            CookieSecureOption value;
            return Enum.TryParse(ConfigurationManager.AppSettings["Adfs:CookieSecure"], true, out value)
                ? value
                : CookieSecureOption.Always;
        }

    }

    internal static class WsFederationChallenge
    {
        private static string authority;
        private static string realm;
        private static ISecureDataFormat<AuthenticationProperties> stateDataFormat;

        public static void Configure(string configuredAuthority, string configuredRealm,
            ISecureDataFormat<AuthenticationProperties> configuredStateDataFormat)
        {
            authority = configuredAuthority.TrimEnd('/');
            realm = configuredRealm;
            stateDataFormat = configuredStateDataFormat;
        }

        public static string CreateLoginUrl(string returnUrl)
        {
            var properties = new AuthenticationProperties { RedirectUri = returnUrl };
            var state = "WsFedOwinState=" + stateDataFormat.Protect(properties);
            return authority + "/ls/?wa=wsignin1.0&wtrealm=" + Uri.EscapeDataString(realm)
                + "&wctx=" + Uri.EscapeDataString(state);
        }
    }

    internal sealed class WsFederationStateDataFormat : ISecureDataFormat<AuthenticationProperties>
    {
        private static readonly PropertiesSerializer Serializer = new PropertiesSerializer();
        private static readonly string[] Purposes = { "InternalNewsBoard", "WsFederation", "v1" };

        public string Protect(AuthenticationProperties data)
        {
            return Protect(data, null);
        }

        public string Protect(AuthenticationProperties data, string purpose)
        {
            var protectedData = MachineKey.Protect(Serializer.Serialize(data), Purposes);
            return Base64UrlEncoder.Encode(protectedData);
        }

        public AuthenticationProperties Unprotect(string protectedText)
        {
            return Unprotect(protectedText, null);
        }

        public AuthenticationProperties Unprotect(string protectedText, string purpose)
        {
            try
            {
                var serialized = MachineKey.Unprotect(Base64UrlEncoder.DecodeBytes(protectedText), Purposes);
                return serialized == null ? null : Serializer.Deserialize(serialized);
            }
            catch (Exception)
            {
                return null;
            }
        }
    }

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
}
