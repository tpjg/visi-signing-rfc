using System.Globalization;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.FileProviders;
using Visi.Web;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://localhost:5080");
builder.Services.AddRazorPages();
builder.Services.AddSingleton<Poc>();
var app = builder.Build();
var poc = app.Services.GetRequiredService<Poc>();

// dotnet run --project src/Web -- init 2026-12-01
if (args is ["init", ..])
{
    poc.StartOver(args.Length > 1 ? DateTime.Parse(args[1], CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal) : null);
    Console.WriteLine($"Created a new PKI, trust repository and empty archive in {poc.Dir}");
    return;
}
if (Directory.Exists(poc.Pki.Trust)) poc.Pki.PublishDue(); else poc.StartOver();

app.UseStaticFiles(new StaticFileOptions
{
    RequestPath = "/trust",
    FileProvider = new PhysicalFileProvider(Path.Combine(poc.Pki.Trust, "status")),
    ContentTypeProvider = new FileExtensionContentTypeProvider(new Dictionary<string, string> { [".crl"] = "application/pkix-crl", [".cer"] = "application/pkix-cert" })
});
app.MapGet("/message/{name}", (string name) => Results.File(poc.Read(name), "application/xml", name));
app.MapRazorPages();
app.Run();
