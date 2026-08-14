using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

[Authorize(Roles = "Admin")]
public class AdminController : Controller
{
    private readonly UserManager<IdentityUser> _userManager;
    private readonly RoleManager<IdentityRole> _roleManager;

    public AdminController(
        UserManager<IdentityUser> userManager,
        RoleManager<IdentityRole> roleManager)
    {
        _userManager = userManager;
        _roleManager = roleManager;
    }


    // =====================================================
    // PAINEL ADMINISTRATIVO
    // =====================================================

    public IActionResult Index()
    {
        return View();
    }


    // =====================================================
    // USUÁRIOS - LISTAR
    // =====================================================

    public async Task<IActionResult> Usuarios()
    {
        var usuarios = _userManager.Users.ToList();

        var rolesPorUsuario =
            new Dictionary<string, string>();

        foreach (var usuario in usuarios)
        {
            var roles =
                await _userManager.GetRolesAsync(usuario);

            var role =
                roles.FirstOrDefault() ?? "Sem Perfil";

            rolesPorUsuario[usuario.Id] = role;
        }

        ViewBag.RolesUsuarios = rolesPorUsuario;

        return View(usuarios);
    }


    // =====================================================
    // USUÁRIO - CRIAR GET
    // =====================================================

    [HttpGet]
    public IActionResult CriarUsuario()
    {
        ViewBag.Roles = _roleManager.Roles.ToList();

        return View();
    }


    // =====================================================
    // USUÁRIO - CRIAR POST
    // =====================================================

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CriarUsuario(
        string email,
        string senha,
        string role)
    {
        ViewBag.Roles = _roleManager.Roles.ToList();

        if (string.IsNullOrWhiteSpace(email))
        {
            ModelState.AddModelError(
                "",
                "Digite o e-mail do usuário.");

            return View();
        }

        if (string.IsNullOrWhiteSpace(senha))
        {
            ModelState.AddModelError(
                "",
                "Digite uma senha.");

            return View();
        }

        var usuarioExistente =
            await _userManager.FindByEmailAsync(email);

        if (usuarioExistente != null)
        {
            ModelState.AddModelError(
                "",
                "Já existe um usuário com esse e-mail.");

            return View();
        }

        var usuario = new IdentityUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = true
        };

        var resultado =
            await _userManager.CreateAsync(
                usuario,
                senha);

        if (!resultado.Succeeded)
        {
            foreach (var erro in resultado.Errors)
            {
                ModelState.AddModelError(
                    "",
                    erro.Description);
            }

            return View();
        }

        if (!string.IsNullOrWhiteSpace(role))
        {
            var roleExiste =
                await _roleManager.RoleExistsAsync(role);

            if (roleExiste)
            {
                await _userManager.AddToRoleAsync(
                    usuario,
                    role);
            }
        }

        TempData["Success"] =
            "Usuário cadastrado com sucesso!";

        return RedirectToAction(nameof(Usuarios));
    }


    // =====================================================
    // USUÁRIO - EDITAR GET
    // =====================================================

    [HttpGet]
    public async Task<IActionResult> EditarUsuario(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return RedirectToAction(nameof(Usuarios));
        }

        var usuario =
            await _userManager.FindByIdAsync(id);

        if (usuario == null)
        {
            TempData["Error"] =
                "Usuário não encontrado.";

            return RedirectToAction(nameof(Usuarios));
        }

        var roles =
            await _userManager.GetRolesAsync(usuario);

        ViewBag.Roles =
            _roleManager.Roles.ToList();

        ViewBag.RoleAtual =
            roles.FirstOrDefault();

        return View(usuario);
    }


    // =====================================================
    // USUÁRIO - EDITAR POST
    // =====================================================

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> EditarUsuario(
        string id,
        string email,
        string role)
    {
        var usuario =
            await _userManager.FindByIdAsync(id);

        if (usuario == null)
        {
            TempData["Error"] =
                "Usuário não encontrado.";

            return RedirectToAction(nameof(Usuarios));
        }

        if (string.IsNullOrWhiteSpace(email))
        {
            ModelState.AddModelError(
                "",
                "Digite um e-mail válido.");

            ViewBag.Roles =
                _roleManager.Roles.ToList();

            var rolesAtual =
                await _userManager.GetRolesAsync(usuario);

            ViewBag.RoleAtual =
                rolesAtual.FirstOrDefault();

            return View(usuario);
        }

        var outroUsuario =
            await _userManager.FindByEmailAsync(email);

        if (outroUsuario != null &&
            outroUsuario.Id != usuario.Id)
        {
            ModelState.AddModelError(
                "",
                "Esse e-mail já está sendo utilizado.");

            ViewBag.Roles =
                _roleManager.Roles.ToList();

            var rolesAtual =
                await _userManager.GetRolesAsync(usuario);

            ViewBag.RoleAtual =
                rolesAtual.FirstOrDefault();

            return View(usuario);
        }

        usuario.Email = email;
        usuario.UserName = email;

        var resultadoEmail =
            await _userManager.UpdateAsync(usuario);

        if (!resultadoEmail.Succeeded)
        {
            foreach (var erro in resultadoEmail.Errors)
            {
                ModelState.AddModelError(
                    "",
                    erro.Description);
            }

            ViewBag.Roles =
                _roleManager.Roles.ToList();

            return View(usuario);
        }

        // Alterar role
        if (!string.IsNullOrWhiteSpace(role))
        {
            var roleExiste =
                await _roleManager.RoleExistsAsync(role);

            if (roleExiste)
            {
                var rolesAtuais =
                    await _userManager.GetRolesAsync(usuario);

                if (rolesAtuais.Any())
                {
                    await _userManager.RemoveFromRolesAsync(
                        usuario,
                        rolesAtuais);
                }

                await _userManager.AddToRoleAsync(
                    usuario,
                    role);
            }
        }

        TempData["Success"] =
            "Usuário atualizado com sucesso!";

        return RedirectToAction(nameof(Usuarios));
    }


    // =====================================================
    // USUÁRIO - EXCLUIR
    // =====================================================

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ExcluirUsuario(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return RedirectToAction(nameof(Usuarios));
        }

        var usuario =
            await _userManager.FindByIdAsync(id);

        if (usuario == null)
        {
            TempData["Error"] =
                "Usuário não encontrado.";

            return RedirectToAction(nameof(Usuarios));
        }

        // Impede o administrador de excluir a própria conta
        var usuarioAtual =
            _userManager.GetUserId(User);

        if (usuarioAtual == usuario.Id)
        {
            TempData["Error"] =
                "Você não pode excluir sua própria conta.";

            return RedirectToAction(nameof(Usuarios));
        }

        var resultado =
            await _userManager.DeleteAsync(usuario);

        if (resultado.Succeeded)
        {
            TempData["Success"] =
                "Usuário excluído com sucesso!";
        }
        else
        {
            TempData["Error"] =
                "Não foi possível excluir o usuário.";
        }

        return RedirectToAction(nameof(Usuarios));
    }


    // =====================================================
    // USUÁRIO - TORNAR ADMIN
    // =====================================================

    public async Task<IActionResult> TornarAdmin(string id)
    {
        var usuario =
            await _userManager.FindByIdAsync(id);

        if (usuario == null)
        {
            TempData["Error"] =
                "Usuário não encontrado.";

            return RedirectToAction(nameof(Usuarios));
        }

        var roles =
            await _userManager.GetRolesAsync(usuario);

        if (roles.Any())
        {
            await _userManager.RemoveFromRolesAsync(
                usuario,
                roles);
        }

        var resultado =
            await _userManager.AddToRoleAsync(
                usuario,
                "Admin");

        if (resultado.Succeeded)
        {
            TempData["Success"] =
                "Usuário agora é administrador!";
        }
        else
        {
            TempData["Error"] =
                "Não foi possível tornar o usuário administrador.";
        }

        return RedirectToAction(nameof(Usuarios));
    }


    // =====================================================
    // ROLES - LISTAR
    // =====================================================

    public IActionResult Roles()
    {
        var roles =
            _roleManager.Roles.ToList();

        return View(roles);
    }


    // =====================================================
    // ROLE - CRIAR GET
    // =====================================================

    [HttpGet]
    public IActionResult CriarRole()
    {
        return View();
    }


    // =====================================================
    // ROLE - CRIAR POST
    // =====================================================

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CriarRole(
        string nome)
    {
        if (string.IsNullOrWhiteSpace(nome))
        {
            ModelState.AddModelError(
                "",
                "Digite o nome do perfil.");

            return View();
        }

        nome = nome.Trim();

        var existe =
            await _roleManager.RoleExistsAsync(nome);

        if (existe)
        {
            ModelState.AddModelError(
                "",
                "Esse perfil já existe.");

            return View();
        }

        var role =
            new IdentityRole(nome);

        var resultado =
            await _roleManager.CreateAsync(role);

        if (resultado.Succeeded)
        {
            TempData["Success"] =
                "Perfil criado com sucesso!";

            return RedirectToAction(nameof(Roles));
        }

        foreach (var erro in resultado.Errors)
        {
            ModelState.AddModelError(
                "",
                erro.Description);
        }

        return View();
    }


    // =====================================================
    // ROLE - EDITAR GET
    // =====================================================

    [HttpGet]
    public async Task<IActionResult> EditarRole(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return RedirectToAction(nameof(Roles));
        }

        var role =
            await _roleManager.FindByIdAsync(id);

        if (role == null)
        {
            TempData["Error"] =
                "Perfil não encontrado.";

            return RedirectToAction(nameof(Roles));
        }

        return View(role);
    }


    // =====================================================
    // ROLE - EDITAR POST
    // =====================================================

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> EditarRole(
        string id,
        string nome)
    {
        var role =
            await _roleManager.FindByIdAsync(id);

        if (role == null)
        {
            TempData["Error"] =
                "Perfil não encontrado.";

            return RedirectToAction(nameof(Roles));
        }

        if (string.IsNullOrWhiteSpace(nome))
        {
            ModelState.AddModelError(
                "",
                "Digite o nome do perfil.");

            return View(role);
        }

        nome = nome.Trim();

        var roleExistente =
            await _roleManager.FindByNameAsync(nome);

        if (roleExistente != null &&
            roleExistente.Id != role.Id)
        {
            ModelState.AddModelError(
                "",
                "Já existe um perfil com esse nome.");

            return View(role);
        }

        role.Name = nome;

        var resultado =
            await _roleManager.UpdateAsync(role);

        if (resultado.Succeeded)
        {
            TempData["Success"] =
                "Perfil atualizado com sucesso!";

            return RedirectToAction(nameof(Roles));
        }

        foreach (var erro in resultado.Errors)
        {
            ModelState.AddModelError(
                "",
                erro.Description);
        }

        return View(role);
    }


    // =====================================================
    // ROLE - EXCLUIR
    // =====================================================

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ExcluirRole(
        string id)
    {
        var role =
            await _roleManager.FindByIdAsync(id);

        if (role == null)
        {
            TempData["Error"] =
                "Perfil não encontrado.";

            return RedirectToAction(nameof(Roles));
        }

        if (role.Name == "Admin")
        {
            TempData["Error"] =
                "O perfil Admin não pode ser excluído.";

            return RedirectToAction(nameof(Roles));
        }

        var resultado =
            await _roleManager.DeleteAsync(role);

        if (resultado.Succeeded)
        {
            TempData["Success"] =
                "Perfil excluído com sucesso!";
        }
        else
        {
            TempData["Error"] =
                "Não foi possível excluir o perfil.";
        }

        return RedirectToAction(nameof(Roles));
    }
}