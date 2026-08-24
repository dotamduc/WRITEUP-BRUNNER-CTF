using System;
using System.Configuration;
using System.Collections.Generic;
using System.Security.Principal;
using System.Security.Claims;
using System.Linq;
using System.Web;
using Microsoft.Owin;

namespace InternalNewsBoard.Models
{
    public static class NewsBoardRoles
    {
        public const string User = "User";
        public const string Editor = "Editor";
        public const string Admin = "Admin";

        public static string Resolve(IPrincipal principal)
        {
            if (principal == null || principal.Identity == null || !principal.Identity.IsAuthenticated)
                return User;

            if (HasRole(principal, Admin)) return Admin;
            if (HasRole(principal, Editor)) return Editor;
            return User;
        }

        public static bool CanEdit(IPrincipal principal)
        {
            if (!IsAuthenticated(principal)) return false;
            var role = Resolve(principal);
            return role == Editor || role == Admin;
        }

        public static bool IsAdmin(IPrincipal principal)
        {
            return IsAuthenticated(principal) && Resolve(principal) == Admin;
        }

        public static bool IsAuthenticated(IPrincipal principal)
        {
            return principal != null && principal.Identity != null && principal.Identity.IsAuthenticated;
        }

        private static bool HasRole(IPrincipal principal, string applicationRole)
        {
            var claimType = ConfigurationManager.AppSettings["Adfs:RoleClaimType"];
            var group = ConfigurationManager.AppSettings["NewsBoard:" + applicationRole + "Group"] ?? applicationRole;
            return PrincipalsFor(principal).Any(candidate =>
                candidate.IsInRole(applicationRole) ||
                candidate.IsInRole(group) ||
                ClaimsFor(candidate).Any(c => IsConfiguredGroupClaim(c, claimType, group)));
        }

        private static bool IsConfiguredGroupClaim(Claim claim, string configuredClaimType, string group)
        {
            // SAML 1.1 attributes whose name is a URI are exposed by the
            // Microsoft handler below the WS-Identity claims namespace.  ADFS
            // installations may therefore produce either form for the same
            // configured group claim.
            var samlClaimType = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/" + configuredClaimType;
            return (string.Equals(claim.Type, configuredClaimType, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(claim.Type, samlClaimType, StringComparison.OrdinalIgnoreCase)) &&
                   string.Equals(claim.Value, group, StringComparison.OrdinalIgnoreCase);
        }

        private static IEnumerable<IPrincipal> PrincipalsFor(IPrincipal principal)
        {
            if (principal != null) yield return principal;

            var context = HttpContext.Current;
            if (context == null) yield break;
            var owinPrincipal = context.GetOwinContext().Authentication.User;
            if (owinPrincipal != null && !object.ReferenceEquals(owinPrincipal, principal)) yield return owinPrincipal;
        }

        private static IEnumerable<Claim> ClaimsFor(IPrincipal principal)
        {
            var claimsPrincipal = principal as ClaimsPrincipal;
            if (claimsPrincipal != null) return claimsPrincipal.Claims;

            var claimsIdentity = principal == null ? null : principal.Identity as ClaimsIdentity;
            return claimsIdentity == null ? Enumerable.Empty<Claim>() : claimsIdentity.Claims;
        }
    }
}
