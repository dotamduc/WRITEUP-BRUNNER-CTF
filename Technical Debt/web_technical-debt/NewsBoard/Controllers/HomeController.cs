using System.Linq;
using System.Web.Mvc;
using System.Collections.Generic;
using InternalNewsBoard.Models;

namespace InternalNewsBoard.Controllers
{
    public class HomeController : Controller
    {
        public ActionResult Index()
        {
            var role = NewsBoardRoles.Resolve(User);
            using (var news = new NewsRepository())
            {
                var published = news.Published();
                return View(new NewsboardHomeViewModel
                {
                    Role = role,
                    Featured = published.Where(p => p.IsFeatured).Take(3).ToList(),
                    Posts = published.Where(p => !p.IsFeatured).Take(6).ToList(),
                    DraftCount = role == NewsBoardRoles.User ? 0 : news.All().Count(p => p.Status == NewsStatus.Draft && (role == NewsBoardRoles.Admin || p.Author == CurrentAuthor()))
                });
            }
        }

        public ActionResult Search(string q)
        {
            q = (q ?? string.Empty).Trim();
            using (var news = new NewsRepository())
            {
                return View(new SearchResultsViewModel
                {
                    Query = q,
                    Posts = string.IsNullOrWhiteSpace(q) ? new List<NewsPost>() : news.SearchPublished(q)
                });
            }
        }

        public ActionResult Events()
        {
            return Information("Events", "Brunnerne gatherings, briefings and carefully scheduled pauses.", new[]
            {
                "All-hands, with a surprisingly layered agenda — 21 March, 10:00–11:00 · Live event",
                "Design community meetup — 28 March, 14:30–15:30 · The Atrium",
                "Wellbeing Wednesday and the ceremonial third coffee — 3 April · Brunnerne-wide"
            });
        }

        public ActionResult Resources()
        {
            return Information("Resources", "Useful Brunnerne routes for people who know where things are.", new[]
            {
                "People directory — find colleagues, teams and the owner of Meeting Room 4.",
                "IT service desk — request help, equipment or access.",
                "Brand cupboard — logos, templates and approved shades of beige.",
                "Learning hub — courses, development resources and the good slide templates."
            });
        }

        public ActionResult Help()
        {
            return Information("Help", "Get help with the Brunnerne Bulletin and internal communications.", new[]
            {
                "Readers can browse, search and open published Brunnerne dispatches.",
                "Editors can create, update and publish their own news posts.",
                "Admins can feature, archive and manage all news posts.",
                "For technical support, contact the IT service desk."
            });
        }

        public ActionResult Notifications()
        {
            return Information("Notifications", "You are up to date.", new[]
            {
                "News notifications are controlled in Account settings.",
                "You will receive alerts only for published Brunnerne dispatches."
            });
        }

        public ActionResult Privacy() { return Information("Privacy", "Brunnerne Inc. protects the personal information used to operate this internal service.", new[] { "Only authenticated employees may access this site.", "Account preferences are stored only to personalise notification delivery." }); }
        public ActionResult Accessibility() { return Information("Accessibility", "This site is designed for keyboard, screen-reader and responsive use.", new[] { "Use the page search to locate published dispatches.", "Contact the Brunnerne communications team to report an accessibility issue." }); }

        private string CurrentAuthor()
        {
            return User.Identity.Name;
        }

        private ActionResult Information(string heading, string intro, IEnumerable<string> items)
        {
            return View("Info", new InformationPageViewModel { Heading = heading, Intro = intro, Items = items.ToList() });
        }
    }
}
