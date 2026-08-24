using System.Web;
using System.Web.Mvc;

namespace InternalNewsBoard
{
    public class FilterConfig
    {
        public static void RegisterGlobalFilters(GlobalFilterCollection filters)
        {
            filters.Add(new HandleErrorAttribute());
            filters.Add(new RestoreHttpContextAttribute());
            // Every MVC endpoint requires an identity established by ADFS.
            // Individual actions can opt out only when they are deliberately marked AllowAnonymous.
            filters.Add(new AdfsAuthorizeAttribute());
        }
    }

    // Mono/XSP can clear HttpContext.Current after MVC completes an action.
    // Razor helpers used while rendering the result still require it.
    public sealed class RestoreHttpContextAttribute : ActionFilterAttribute
    {
        public const string ContextItemKey = "InternalNewsBoard.OriginalHttpContext";

        public override void OnActionExecuting(ActionExecutingContext filterContext)
        {
            if (HttpContext.Current != null)
                filterContext.HttpContext.Items[ContextItemKey] = HttpContext.Current;
        }

        public override void OnActionExecuted(ActionExecutedContext filterContext)
        {
            Restore(filterContext.HttpContext);
        }

        public override void OnResultExecuting(ResultExecutingContext filterContext)
        {
            Restore(filterContext.HttpContext);
        }

        private static void Restore(HttpContextBase context)
        {
            var original = context.Items[ContextItemKey] as HttpContext;
            if (original != null) HttpContext.Current = original;
        }
    }
}
