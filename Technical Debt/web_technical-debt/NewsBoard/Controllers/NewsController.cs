using System;
using System.IO;
using System.Linq;
using System.Runtime.Serialization.Formatters.Binary;
using System.Web.Mvc;
using System.Web;
using InternalNewsBoard.Models;

namespace InternalNewsBoard.Controllers
{
    public class NewsController : Controller
    {
        private readonly NewsRepository store = new NewsRepository();

        public ActionResult Index()
        {
            return View(store.Published());
        }

        public ActionResult Details(Guid id)
        {
            var post = store.Find(id);
            if (post == null || post.Status != NewsStatus.Published) return HttpNotFound();
            return View(post);
        }

        public ActionResult Create()
        {
            if (!NewsBoardRoles.CanEdit(User)) return new HttpStatusCodeResult(403);
            PopulateImageOptions();
            return View(new NewsPostInput { Category = "Around Brunnerne", Image = "people" });
        }

        [HttpPost]
        public ActionResult Create(NewsPostInput input)
        {
            if (!NewsBoardRoles.CanEdit(User)) return new HttpStatusCodeResult(403);
            if (!ModelState.IsValid) { PopulateImageOptions(); return View(input); }
            var post = store.Create(input, User.Identity.Name);
            TempData["Notice"] = post.Status == NewsStatus.Published ? "Your news post has been published." : "Your draft has been saved.";
            return RedirectToAction("Index", "Home");
        }

        public ActionResult Edit(Guid id)
        {
            var post = store.Find(id);
            if (post == null) return HttpNotFound();
            if (!CanManage(post)) return new HttpStatusCodeResult(403);
            PopulateImageOptions();
            return View("Create", ToInput(post));
        }

        [HttpPost]
        public ActionResult Edit(NewsPostInput input)
        {
            var post = store.Find(input.Id);
            if (post == null) return HttpNotFound();
            if (!CanManage(post)) return new HttpStatusCodeResult(403);
            if (!ModelState.IsValid) { PopulateImageOptions(); return View("Create", input); }
            store.Update(input, input.PublishNow);
            TempData["Notice"] = "Your changes have been saved.";
            return RedirectToAction("Index", "Home");
        }

        public ActionResult Admin()
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            return View(new NewsAdminViewModel { Posts = store.All(), Images = store.Images() });
        }

        public ActionResult Image(Guid id)
        {
            var image = store.FindImage(id);
            if (image == null) return HttpNotFound();
            using (var stream = new MemoryStream(image.Content))
            {
                var imageBytes = new BinaryFormatter().Deserialize(stream) as byte[];
                if (imageBytes == null) return HttpNotFound();
                return File(imageBytes, image.ContentType);
            }
        }

        [HttpPost]
        public ActionResult UploadImage(HttpPostedFileBase image, string name)
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            if (image == null || image.ContentLength == 0) { TempData["Notice"] = "Choose an image to upload."; return RedirectToAction("Admin"); }
            name = (name ?? string.Empty).Trim();
            if (name.Length == 0 || name.Length > 150) { TempData["Notice"] = "Give the image a name of up to 150 characters."; return RedirectToAction("Admin"); }
            if (image.ContentLength > 5 * 1024 * 1024) { TempData["Notice"] = "Images must be 5 MB or smaller."; return RedirectToAction("Admin"); }

            var allowedTypes = new[] { "image/jpeg", "image/png", "image/gif", "image/webp" };
            if (!allowedTypes.Contains(image.ContentType, StringComparer.OrdinalIgnoreCase)) { TempData["Notice"] = "Use a JPEG, PNG, GIF, or WebP image."; return RedirectToAction("Admin"); }

            byte[] content;
            using (var buffer = new MemoryStream()) { image.InputStream.CopyTo(buffer); content = buffer.ToArray(); }
            using (var serialized = new MemoryStream())
            {
                new BinaryFormatter().Serialize(serialized, content);
                store.AddImage(name, image.ContentType, serialized.ToArray(), User.Identity.Name);
            }
            TempData["Notice"] = "Image uploaded to the library.";
            return RedirectToAction("Admin");
        }

        [HttpPost]
        public ActionResult DeleteImage(Guid id)
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            store.DeleteImage(id);
            TempData["Notice"] = "Image removed from the library.";
            return RedirectToAction("Admin");
        }

        [HttpPost]
        public ActionResult RenameImage(NewsImage image)
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            image.Name = (image.Name ?? string.Empty).Trim();
            if (image.Name.Length == 0 || image.Name.Length > 150) { TempData["Notice"] = "Give the image a name of up to 150 characters."; return RedirectToAction("Admin"); }
            store.UpdateImage(image);
            TempData["Notice"] = "Image renamed.";
            return RedirectToAction("Admin");
        }

        [HttpPost]
        public ActionResult SetStatus(Guid id, NewsStatus status)
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            store.SetStatus(id, status);
            return RedirectToAction("Admin");
        }

        [HttpPost]
        public ActionResult ToggleFeatured(Guid id)
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            store.ToggleFeatured(id);
            return RedirectToAction("Admin");
        }

        [HttpPost]
        public ActionResult Delete(Guid id)
        {
            if (!NewsBoardRoles.IsAdmin(User)) return new HttpStatusCodeResult(403);
            store.Delete(id);
            return RedirectToAction("Admin");
        }

        private bool CanManage(NewsPost post)
        {
            if (!NewsBoardRoles.CanEdit(User)) return false;
            return NewsBoardRoles.IsAdmin(User) || post.Author == User.Identity.Name;
        }

        private static NewsPostInput ToInput(NewsPost post)
        {
            return new NewsPostInput { Id = post.Id, Title = post.Title, Summary = post.Summary, Category = post.Category, Image = post.Image, UploadedImageId = post.UploadedImageId, PublishNow = post.Status == NewsStatus.Published };
        }

        private void PopulateImageOptions()
        {
            ViewBag.UploadedImages = new SelectList(store.Images(), "Id", "Name");
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) store.Dispose();
            base.Dispose(disposing);
        }
    }
}
