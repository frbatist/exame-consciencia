using System.Security.Claims;
using ExameDeConsciencia.Infrastructure.Identity;
using ExameDeConsciencia.Infrastructure.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace ExameDeConsciencia.API.Controllers;

[ApiController]
[Route("auth")]
public class AuthController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly ITokenService _tokenService;

    public AuthController(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        ITokenService tokenService)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _tokenService = tokenService;
    }

    /// <summary>
    /// Inicia o fluxo OAuth com o provedor externo (Google, Facebook, Microsoft).
    /// Redireciona o browser para a tela de login do provedor.
    /// </summary>
    [HttpGet("external-login")]
    public IActionResult ExternalLogin([FromQuery] string provider, [FromQuery] string? returnUrl = "/")
    {
        var redirectUrl = Url.Action(nameof(ExternalLoginCallback), values: new { returnUrl });
        var properties = _signInManager.ConfigureExternalAuthenticationProperties(provider, redirectUrl);
        return Challenge(properties, provider);
    }

    /// <summary>
    /// Callback chamado pelo provedor OAuth após autenticação.
    /// Cria ou recupera o usuário e retorna um JWT.
    /// </summary>
    [HttpGet("external-login-callback")]
    public async Task<IActionResult> ExternalLoginCallback([FromQuery] string? returnUrl = "/")
    {
        var info = await _signInManager.GetExternalLoginInfoAsync();
        if (info is null)
            return BadRequest(new { error = "Falha ao obter informações do provedor externo." });

        var signInResult = await _signInManager.ExternalLoginSignInAsync(
            info.LoginProvider, info.ProviderKey,
            isPersistent: false, bypassTwoFactor: true);

        ApplicationUser user;

        if (signInResult.Succeeded)
        {
            user = (await _userManager.FindByLoginAsync(info.LoginProvider, info.ProviderKey))!;
        }
        else
        {
            var email = info.Principal.FindFirstValue(ClaimTypes.Email)
                        ?? info.Principal.FindFirstValue("email");

            if (string.IsNullOrEmpty(email))
                return BadRequest(new { error = "E-mail não fornecido pelo provedor." });

            user = await _userManager.FindByEmailAsync(email)
                   ?? new ApplicationUser
                   {
                       UserName = email,
                       Email = email,
                       DisplayName = info.Principal.FindFirstValue(ClaimTypes.Name),
                       AvatarUrl = info.Principal.FindFirstValue("picture"),
                       EmailConfirmed = true
                   };

            if (string.IsNullOrEmpty(user.Id))
            {
                var createResult = await _userManager.CreateAsync(user);
                if (!createResult.Succeeded)
                    return BadRequest(new { errors = createResult.Errors });
            }

            await _userManager.AddLoginAsync(user, info);
        }

        var roles = await _userManager.GetRolesAsync(user);
        var jwt = _tokenService.GenerateAccessToken(user, roles);

        return Ok(new
        {
            access_token = jwt,
            token_type = "Bearer",
            expires_in = 3600,
            user = new
            {
                id = user.Id,
                email = user.Email,
                displayName = user.DisplayName,
                avatarUrl = user.AvatarUrl
            }
        });
    }

    /// <summary>
    /// Retorna os dados do usuário autenticado via JWT.
    /// </summary>
    [Authorize]
    [HttpGet("me")]
    public async Task<IActionResult> Me()
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? User.FindFirstValue(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub);

        var user = await _userManager.FindByIdAsync(userId!);
        if (user is null) return NotFound();

        return Ok(new
        {
            id = user.Id,
            email = user.Email,
            displayName = user.DisplayName,
            avatarUrl = user.AvatarUrl,
            createdAt = user.CreatedAt
        });
    }
}
