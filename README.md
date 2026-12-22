# Exe 5s Apps

Official verified Apps & Extensions repository for **Exe 5s** (`razthexd/Exe5-Apps`).

Apps extend **Exe 5s** with extra utilities, automation, analytics, UI widgets, and moderation tools. Every app in this repository is reviewed before merging to ensure safety, compatibility, and quality.

---

## Discover & Install Apps

1. Open **Roblox Studio** and open **Exe 5s Onboarding**.
2. Go to the **Apps** tab in the sidebar.
3. Browse or search the library, click an app to open its **Detail Page** (showing **Latest Version**, **Installed Version**, **Minimum Build**, **Format**, **Author**, and **Changelog**).
4. Click **Install** (or **Update** when a newer version is published on GitHub).

Installed apps live inside:
- `ServerScriptService.exe_manager.addons.<app-id>` (Server / Client / PublicClient runtime)
- `ReplicatedStorage.exe_storage.apps.<app-id>` (optional Shared modules)

They are automatically preserved whenever you update **Exe 5s**.

---

## Supported App Formats

| Format | Files | Best For |
| --- | --- | --- |
| **`luau`** | `app.json` + any of `server.luau`, `client.luau`, `public_client.luau`, `shared.luau` | Lightweight scripts, automation, HUDs, extra commands |
| **`bundle`** | `app.json` + `app.rbxmx` (auto-converted to `bundle.json` on merge) | Complex UI trees, models, folders, sounds, and multi-script systems |

---

## Submitting an App (Pull Request)

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full manifest schema, folder layout, and security rules.

1. Fork this repository and add your app under `apps/<your-app-id>/`.
2. Open a Pull Request — **GitHub Actions** (`validate-pr.yml`) automatically validates `app.json`, checks SemVer & `minBuild`, scans all Luau code for unsafe patterns, and dry-runs `.rbxmx` conversion.
3. Once reviewed and merged into `main`, **GitHub Actions** (`build-apps.yml`) automatically converts any `.rbxmx` into `bundle.json`, regenerates `registry.json`, and publishes the update live to every **Exe 5s** plugin.

---

## Repository Setup (Maintainer)

After pushing this repository to `https://github.com/razthexd/Exe5-Apps`:
1. Go to **Settings → Actions → General → Workflow permissions**.
2. Select **Read and write permissions** and click **Save** so `build-apps.yml` can auto-commit `bundle.json` and `registry.json` on every merge to `main`.
