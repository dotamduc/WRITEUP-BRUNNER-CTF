using System;
using System.Data.Entity.Migrations;
using InternalNewsBoard.Models;
using MySql.Data.EntityFramework;

namespace InternalNewsBoard.Migrations
{
    internal sealed class Configuration : DbMigrationsConfiguration<NewsboardContext>
    {
        public Configuration()
        {
            AutomaticMigrationsEnabled = true;
            AutomaticMigrationDataLossAllowed = false;
            ContextKey = "InternalNewsBoard.Models.NewsboardContext";
            SetSqlGenerator("MySql.Data.MySqlClient", new MySqlMigrationSqlGenerator());
        }

        protected override void Seed(NewsboardContext context)
        {
            context.NewsPosts.AddOrUpdate(p => p.Id,
                new NewsPost { Id = Guid.Parse("d1f0c4e9-bd07-4e1a-8bd7-9c434352af04"), Title = "Brunnerne Inc. welcomes a very rounded quarter", Summary = "A note from leadership on momentum, priorities and the unexplained arrival of a silver cake stand in Meeting Room 4.", Category = "Around Brunnerne", Author = "Maya Chen", CreatedOn = DateTime.UtcNow.AddDays(-1), PublishedOn = DateTime.UtcNow.AddDays(-1), Status = NewsStatus.Published, IsFeatured = true, Image = "people" },
                new NewsPost { Id = Guid.Parse("9bc630e8-bc6f-4b84-bb3a-388c56ee2856"), Title = "Meet the Office of Strategic Sprinkles", Summary = "A look inside the small team keeping our ideas, noticeboards and occasionally the kitchen shelves in excellent order.", Category = "Office lore", Author = "Sophie Williams", CreatedOn = DateTime.UtcNow.AddDays(-3), PublishedOn = DateTime.UtcNow.AddDays(-3), Status = NewsStatus.Published, IsFeatured = true, Image = "studio" },
                new NewsPost { Id = Guid.Parse("020c64fd-072f-43e6-9c76-f07494cb46f4"), Title = "Brunnerne Inc. receives the Golden Stapler", Summary = "The award committee praised our collaboration, tidy cables and our remarkably calm response to a frosting-related calendar invite.", Category = "Recognition", Author = "People team", CreatedOn = DateTime.UtcNow.AddDays(-6), PublishedOn = DateTime.UtcNow.AddDays(-6), Status = NewsStatus.Published, IsFeatured = true, Image = "award" },
                new NewsPost { Id = Guid.Parse("d8cda4e2-b35c-49bd-a9f1-da80cf8e4fc4"), Title = "Learning week: sharp skills, softer landings", Summary = "Five days of practical workshops, useful conversations and a session on making presentations rise to the occasion.", Category = "Learning", Author = "Sarah Kim", CreatedOn = DateTime.UtcNow.AddDays(-2), PublishedOn = DateTime.UtcNow.AddDays(-2), Status = NewsStatus.Published, Image = "learning" },
                new NewsPost { Id = Guid.Parse("b677fb01-0f02-4c99-bb53-b91f7ffdc54e"), Title = "A more flexible way to work together", Summary = "Our refreshed team agreements help us be intentional about time together, focused apart and clear about who last used the good fork.", Category = "Ways of working", Author = "Ravi Lal", CreatedOn = DateTime.UtcNow.AddDays(-5), PublishedOn = DateTime.UtcNow.AddDays(-5), Status = NewsStatus.Published, Image = "workspace" },
                new NewsPost { Id = Guid.Parse("ec060b31-8ee6-40cd-8644-3d94c8cdd508"), Title = "Draft: The great breakroom fork audit", Summary = "A draft note regarding inventory, responsibility and several forks that may have gone travelling.", Category = "Office notices", Author = "Alex Morgan", CreatedOn = DateTime.UtcNow, Status = NewsStatus.Draft, Image = "community" });
        }
    }
}
