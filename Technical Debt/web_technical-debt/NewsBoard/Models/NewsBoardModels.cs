using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Data.Entity;
using System.Linq;

namespace InternalNewsBoard.Models
{
    public enum NewsStatus { Draft, Published, Archived }

    public class NewsPost
    {
        public Guid Id { get; set; }
        [Required, StringLength(110)] public string Title { get; set; }
        [Required, StringLength(700)] public string Summary { get; set; }
        [Required, StringLength(60)] public string Category { get; set; }
        [Required, StringLength(150)] public string Author { get; set; }
        public DateTime CreatedOn { get; set; }
        public DateTime? PublishedOn { get; set; }
        public NewsStatus Status { get; set; }
        public bool IsFeatured { get; set; }
        [Required, StringLength(40)] public string Image { get; set; }
        public Guid? UploadedImageId { get; set; }
    }

    public class NewsPostInput
    {
        public Guid Id { get; set; }
        [Required, StringLength(110)] public string Title { get; set; }
        [Required, StringLength(700)] public string Summary { get; set; }
        [Required, StringLength(60)] public string Category { get; set; }
        [Required] public string Image { get; set; }
        public Guid? UploadedImageId { get; set; }
        public bool PublishNow { get; set; }
    }

    public class NewsboardHomeViewModel
    {
        public string Role { get; set; }
        public IList<NewsPost> Featured { get; set; }
        public IList<NewsPost> Posts { get; set; }
        public int DraftCount { get; set; }
        public bool CanEdit { get { return Role == NewsBoardRoles.Editor || Role == NewsBoardRoles.Admin; } }
        public bool IsAdmin { get { return Role == NewsBoardRoles.Admin; } }
    }

    public class SearchResultsViewModel
    {
        public string Query { get; set; }
        public IList<NewsPost> Posts { get; set; }
    }

    public class UserPreference
    {
        [Key, StringLength(256)] public string UserName { get; set; }
        public bool EmailNotifications { get; set; }
        public bool WeeklyDigest { get; set; }
    }

    public class AccountViewModel
    {
        public string UserName { get; set; }
        public string Role { get; set; }
        public bool EmailNotifications { get; set; }
        public bool WeeklyDigest { get; set; }
    }

    public class NewsImage
    {
        public Guid Id { get; set; }
        [Required, StringLength(150)] public string Name { get; set; }
        [Required, StringLength(100)] public string ContentType { get; set; }
        [Required] public byte[] Content { get; set; }
        public DateTime CreatedOn { get; set; }
        [Required, StringLength(150)] public string UploadedBy { get; set; }
    }

    public class NewsAdminViewModel
    {
        public IList<NewsPost> Posts { get; set; }
        public IList<NewsImage> Images { get; set; }
    }

    public class InformationPageViewModel
    {
        public string Heading { get; set; }
        public string Intro { get; set; }
        public IList<string> Items { get; set; }
    }

    public class NewsboardContext : DbContext
    {
        public NewsboardContext() : base("name=NewsboardContext") { }

        public DbSet<NewsPost> NewsPosts { get; set; }
        public DbSet<UserPreference> UserPreferences { get; set; }
        public DbSet<NewsImage> NewsImages { get; set; }

        protected override void OnModelCreating(DbModelBuilder modelBuilder)
        {
            modelBuilder.Entity<NewsPost>().ToTable("news_posts");
            modelBuilder.Entity<NewsPost>().Property(p => p.Status).HasColumnName("status");
            modelBuilder.Entity<UserPreference>().ToTable("user_preferences");
            modelBuilder.Entity<NewsImage>().ToTable("news_images");
            base.OnModelCreating(modelBuilder);
        }
    }

    public sealed class NewsRepository : IDisposable
    {
        private readonly NewsboardContext db;

        public NewsRepository() : this(new NewsboardContext()) { }
        internal NewsRepository(NewsboardContext context) { db = context; }

        public IList<NewsPost> Published()
        {
            return db.NewsPosts.AsNoTracking().Where(p => p.Status == NewsStatus.Published).OrderByDescending(p => p.PublishedOn).ToList();
        }

        public IList<NewsPost> All()
        {
            return db.NewsPosts.AsNoTracking().OrderByDescending(p => p.CreatedOn).ToList();
        }

        public IList<NewsImage> Images()
        {
            return db.NewsImages.AsNoTracking().OrderByDescending(i => i.CreatedOn).ToList();
        }

        public NewsImage FindImage(Guid id)
        {
            return db.NewsImages.AsNoTracking().SingleOrDefault(i => i.Id == id);
        }

        public NewsImage AddImage(string name, string contentType, byte[] content, string uploadedBy)
        {
            var image = new NewsImage { Id = Guid.NewGuid(), Name = name, ContentType = contentType, Content = content, CreatedOn = DateTime.UtcNow, UploadedBy = uploadedBy };
            db.NewsImages.Add(image);
            db.SaveChanges();
            return image;
        }

        public bool DeleteImage(Guid id)
        {
            var image = db.NewsImages.SingleOrDefault(i => i.Id == id);
            if (image == null) return false;
            foreach (var post in db.NewsPosts.Where(p => p.UploadedImageId == id)) post.UploadedImageId = null;
            db.NewsImages.Remove(image);
            db.SaveChanges();
            return true;
        }

        public bool UpdateImage(NewsImage input)
        {
            var image = db.NewsImages.SingleOrDefault(i => i.Id == input.Id);
            if (image == null) return false;
            image.Name = input.Name.Trim();
            if (input.ContentType != null) image.ContentType = input.ContentType;
            if (input.Content != null) image.Content = input.Content;
            db.SaveChanges();
            return true;
        }

        public IList<NewsPost> SearchPublished(string query)
        {
            return db.NewsPosts.AsNoTracking()
                .Where(p => p.Status == NewsStatus.Published &&
                    (p.Title.Contains(query) || p.Summary.Contains(query) || p.Category.Contains(query) || p.Author.Contains(query)))
                .OrderByDescending(p => p.PublishedOn).ToList();
        }

        public UserPreference GetPreference(string userName)
        {
            return db.UserPreferences.SingleOrDefault(p => p.UserName == userName) ??
                new UserPreference { UserName = userName, EmailNotifications = true, WeeklyDigest = true };
        }

        public void SavePreference(UserPreference preference)
        {
            var existing = db.UserPreferences.SingleOrDefault(p => p.UserName == preference.UserName);
            if (existing == null) db.UserPreferences.Add(preference);
            else
            {
                existing.EmailNotifications = preference.EmailNotifications;
                existing.WeeklyDigest = preference.WeeklyDigest;
            }
            db.SaveChanges();
        }

        public NewsPost Find(Guid id)
        {
            return db.NewsPosts.SingleOrDefault(p => p.Id == id);
        }

        public NewsPost Create(NewsPostInput input, string author)
        {
            var now = DateTime.UtcNow;
            var post = new NewsPost
            {
                Id = Guid.NewGuid(), Title = input.Title.Trim(), Summary = input.Summary.Trim(), Category = input.Category.Trim(), Image = input.Image,
                Author = author, UploadedImageId = input.UploadedImageId, CreatedOn = now, Status = input.PublishNow ? NewsStatus.Published : NewsStatus.Draft,
                PublishedOn = input.PublishNow ? (DateTime?)now : null
            };
            db.NewsPosts.Add(post);
            db.SaveChanges();
            return post;
        }

        public bool Update(NewsPostInput input, bool publishNow)
        {
            var post = db.NewsPosts.SingleOrDefault(p => p.Id == input.Id);
            if (post == null) return false;
            post.Title = input.Title.Trim(); post.Summary = input.Summary.Trim(); post.Category = input.Category.Trim(); post.Image = input.Image; post.UploadedImageId = input.UploadedImageId;
            if (publishNow && post.Status != NewsStatus.Published) { post.Status = NewsStatus.Published; post.PublishedOn = DateTime.UtcNow; }
            db.SaveChanges();
            return true;
        }

        public bool SetStatus(Guid id, NewsStatus status)
        {
            var post = db.NewsPosts.SingleOrDefault(p => p.Id == id);
            if (post == null) return false;
            post.Status = status;
            if (status == NewsStatus.Published && post.PublishedOn == null) post.PublishedOn = DateTime.UtcNow;
            db.SaveChanges();
            return true;
        }

        public bool ToggleFeatured(Guid id)
        {
            var post = db.NewsPosts.SingleOrDefault(p => p.Id == id);
            if (post == null) return false;
            post.IsFeatured = !post.IsFeatured;
            db.SaveChanges();
            return true;
        }

        public bool Delete(Guid id)
        {
            var post = db.NewsPosts.SingleOrDefault(p => p.Id == id);
            if (post == null) return false;
            db.NewsPosts.Remove(post);
            db.SaveChanges();
            return true;
        }

        public void Dispose() { db.Dispose(); }
    }
}
