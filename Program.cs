using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<IdentityDbContext>(options =>
    options.UseInMemoryDatabase("AuthDb"));

builder.Services.AddIdentity<IdentityUser, IdentityRole>()
    .AddEntityFrameworkStores<IdentityDbContext>()
    .AddDefaultTokenProviders();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/login";
    options.AccessDeniedPath = "/access-denied";
    options.ExpireTimeSpan = TimeSpan.FromHours(2);

    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});

builder.Services.AddAuthentication()
    .AddGoogle(options =>
    {
        options.ClientId = builder.Configuration["Authentication:Google:ClientId"]
            ?? throw new InvalidOperationException("Google ClientId is missing");
        options.ClientSecret = builder.Configuration["Authentication:Google:ClientSecret"]
            ?? throw new InvalidOperationException("Google ClientSecret is missing");

        options.ClaimActions.MapJsonKey("avatar_url", "picture");
        options.SaveTokens = true;
    });

builder.Services.AddTransient<IClaimsTransformation, CompanyAdminClaimsTransformation>();

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/register", async (UserManager<IdentityUser> userManager, RegisterDto dto) =>
{
    var user = new IdentityUser { UserName = dto.Email, Email = dto.Email };

    var result = await userManager.CreateAsync(user, dto.Password);

    if (result.Succeeded) return Results.Ok("User registered successfully");
    return Results.BadRequest(result.Errors);
});

app.MapGet("/login-google", (SignInManager<IdentityUser> signInManager) =>
{
    var properties = signInManager.ConfigureExternalAuthenticationProperties("Google", "/signin-google-callback");
    return Results.Challenge(properties, ["Google"]);
});

app.MapGet("/signin-google-callback", async (SignInManager<IdentityUser> signInManager, UserManager<IdentityUser> userManager) =>
{
    var info = await signInManager.GetExternalLoginInfoAsync();
    if (info == null) return Results.Redirect("/login?error=true");

    var email = info.Principal.FindFirstValue(ClaimTypes.Email);
    if (string.IsNullOrEmpty(email)) return Results.Redirect("/login?error=no_email");

    var user = await userManager.FindByEmailAsync(email);

    if (user == null)
    {
        user = new IdentityUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = true
        };

        var createResult = await userManager.CreateAsync(user);
        if (!createResult.Succeeded)
            return Results.Redirect("/login?error=create_failed");
    }

    var existingLogins = await userManager.GetLoginsAsync(user);
    if (!existingLogins.Any(l => l.LoginProvider == info.LoginProvider && l.ProviderKey == info.ProviderKey))
    {
        var addLoginResult = await userManager.AddLoginAsync(user, info);
        if (!addLoginResult.Succeeded)
            return Results.Redirect("/login?error=link_failed");
    }

    await signInManager.SignInAsync(user, isPersistent: false);

    return Results.Redirect("/dashboard");
});

app.MapGet("/login", () => Results.Content(
    "<h2>Login</h2><a href='/login-google'>Sign in with Google</a>",
    "text/html; charset=utf-8"));

app.MapGet("/access-denied", () => Results.Content(
    "<h2>403 - Access Denied</h2>",
    "text/html; charset=utf-8"));

app.MapGet("/dashboard", [Authorize] (ClaimsPrincipal user) =>
{
    return Results.Ok(new
    {
        Email = user.FindFirstValue(ClaimTypes.Email),
        Avatar = user.FindFirstValue("avatar_url"),
        IsAdmin = user.IsInRole("Admin"),
        AllClaims = user.Claims.Select(c => new { c.Type, c.Value })
    });
});

app.MapGet("/admin-only", [Authorize(Roles = "Admin")] () => Results.Ok("Welcome to the admin panel!"));

app.Run();

public record RegisterDto(string Email, string Password);

public class CompanyAdminClaimsTransformation : IClaimsTransformation
{
    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        var clone = principal.Clone();
        var newIdentity = (ClaimsIdentity)clone.Identity!;

        var email = newIdentity.FindFirst(ClaimTypes.Email)?.Value;

        if (!string.IsNullOrEmpty(email) &&
            email.EndsWith("@mycompany.com", StringComparison.OrdinalIgnoreCase) &&
            !newIdentity.HasClaim(ClaimTypes.Role, "Admin"))
        {
            newIdentity.AddClaim(new Claim(ClaimTypes.Role, "Admin"));
        }

        return Task.FromResult(clone);
    }
}