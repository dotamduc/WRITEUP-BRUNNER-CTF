using System.Web.Mvc;
using System.Web;

namespace InternalNewsBoard
{
    public sealed class AdfsAuthorizeAttribute : AuthorizeAttribute
    {
        protected override void HandleUnauthorizedRequest(AuthorizationContext filterContext)
        {
            var returnUrl = filterContext.HttpContext.Request.RawUrl;
            filterContext.Result = new RedirectResult(WsFederationChallenge.CreateLoginUrl(returnUrl));
        }
    }
}
