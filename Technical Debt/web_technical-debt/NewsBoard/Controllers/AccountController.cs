using System;
using System.Web.Mvc;
using System.Web;
using Microsoft.Owin;
using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Cookies;
using Microsoft.Owin.Security.WsFederation;
using InternalNewsBoard.Models;

namespace InternalNewsBoard.Controllers
{
    public class AccountController : Controller
    {
        public ActionResult Index()
        {
            return View(BuildModel());
        }

        public ActionResult Settings()
        {
            return View(BuildModel());
        }

        [HttpPost]
        public ActionResult Settings(AccountViewModel model)
        {
            if (!ModelState.IsValid) return View(model);
            using (var repository = new NewsRepository())
            {
                repository.SavePreference(new UserPreference
                {
                    UserName = User.Identity.Name,
                    EmailNotifications = model.EmailNotifications,
                    WeeklyDigest = model.WeeklyDigest
                });
            }
            TempData["Notice"] = "Your account settings have been saved.";
            return RedirectToAction("Settings");
        }

        [HttpPost]
        public ActionResult SignOut()
        {
            HttpContext.GetOwinContext().Authentication.SignOut(
                new AuthenticationProperties { RedirectUri = Url.Action("Index", "Home") },
                CookieAuthenticationDefaults.AuthenticationType,
                WsFederationAuthenticationDefaults.AuthenticationType);
            return new EmptyResult();
        }

        private AccountViewModel BuildModel()
        {
            using (var repository = new NewsRepository())
            {
                var preference = repository.GetPreference(User.Identity.Name);
                return new AccountViewModel
                {
                    UserName = User.Identity.Name,
                    Role = NewsBoardRoles.Resolve(User),
                    EmailNotifications = preference.EmailNotifications,
                    WeeklyDigest = preference.WeeklyDigest
                };
            }
        }
    }
}
