var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/health", () => Results.Ok(new { status = "ok", service = "sample-dotnet-service" }));

app.Run("http://127.0.0.1:5000");
