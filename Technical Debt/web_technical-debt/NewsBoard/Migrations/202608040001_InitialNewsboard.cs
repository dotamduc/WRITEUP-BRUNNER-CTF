using System;
using System.Data.Entity.Migrations;

namespace InternalNewsBoard.Migrations
{
    public partial class InitialNewsboard : DbMigration
    {
        public override void Up()
        {
            CreateTable(
                "news_posts",
                c => new
                {
                    Id = c.Guid(nullable: false),
                    Title = c.String(nullable: false, maxLength: 110),
                    Summary = c.String(nullable: false, maxLength: 700),
                    Category = c.String(nullable: false, maxLength: 60),
                    Author = c.String(nullable: false, maxLength: 150),
                    CreatedOn = c.DateTime(nullable: false),
                    PublishedOn = c.DateTime(),
                    status = c.Int(nullable: false),
                    IsFeatured = c.Boolean(nullable: false),
                    Image = c.String(nullable: false, maxLength: 40)
                })
                .PrimaryKey(t => t.Id);
        }

        public override void Down() { DropTable("news_posts"); }
    }
}
