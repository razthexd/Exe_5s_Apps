# Contributing to Exe 5s Apps

Thank you for building an App for **Exe 5s**! Follow the structure below before opening a Pull Request.

---

## 1. Folder Structure

Create a folder inside `apps/` whose name **exactly matches** your app `id` (lowercase alphanumeric, `-`, `_`, 2–41 chars):

### Option A: Luau Script App (`format: "luau"`)
```text
apps/my-cool-app/
├── app.json
├── server.luau        (optional — runs on server in ServerScriptService.exe_manager.addons.<id>)
├── client.luau        (optional — delivered to permitted admins in PlayerGui.exe.apps.<id>)
├── public_client.luau (optional — delivered to all players in PlayerGui.exe.apps.<id>)
└── shared.luau        (optional — ModuleScript in ReplicatedStorage.exe_storage.apps.<id>)
```

### Option B: Model / UI Bundle App (`format: "bundle"`)
```text
apps/my-ui-app/
├── app.json
└── app.rbxmx          (exported XML model from Roblox Studio; auto-converted to bundle.json on merge)
```

Inside `app.rbxmx`, organize your top-level `Folder` with optional subfolders:
- `Server` — stays in `ServerScriptService.exe_manager.addons.<id>` (its `Script`s run on the server)
- `Client` — cloned into `PlayerGui.exe.apps.<id>` for permitted admins (its `LocalScript`s auto-enable)
- `PublicClient` — cloned into `PlayerGui.exe.apps.<id>` for all players (its `LocalScript`s auto-enable)
- `Shared` — moved to `ReplicatedStorage.exe_storage.apps.<id>` on install

---

## 2. `app.json` Manifest Schema

```json
{
  "id": "my-cool-app",
  "name": "My Cool App",
  "author": "YourRobloxUsername",
  "version": "1.0.0",
  "minBuild": 520,
  "category": "Utility",
  "icon": "rbxassetid://97261141732706",
  "description": "Short, clear summary of what your app adds to Exe 5s.",
  "changelog": "Initial release."
}
```

- **Allowed `category` values:** `Utility`, `Moderation`, `Fun`, `Analytics`, `UI`, `Automation`, `Security`
- **`version`:** SemVer (`MAJOR.MINOR` or `MAJOR.MINOR.PATCH`, e.g. `1.0.0`, `1.2.1`)
- **`minBuild`:** Minimum Exe 5s build required (e.g. `520` or `520.1`). Users on an older build will see an **Incompatible** notice on the app detail page.
- **`icon` / `logo`:** Must be a valid `rbxassetid://<digits>`. Full artwork/logos (square image) render edge-to-edge inside rounded App Store tiles; `logo` is optional if you want a separate full-bleed logo image.
- **`featured` / `isNew`:** Optional booleans (`true`) used by maintainers to highlight apps in the **FEATURED** and **NEW** shelves.

---

## 3. Publishing an Update

To release a new version of an existing app:
1. Update your `.luau` or `.rbxmx` files.
2. Bump `"version"` in `app.json` (e.g. `1.0.0` -> `1.1.0`) and update `"changelog"`.
3. Open a PR. Once merged, every user with an older version installed will immediately see an **Update** badge and button inside **Exe 5s Onboarding → Apps**.

---

## 4. Security & Validation Rules

Automated CI (`python3 tools/build_registry.py --check`) rejects any PR that contains:
- `getfenv()`, `setfenv()`, or `loadstring()`
- External numeric `require(12345678)` or hex `require(0x...)`
- Obfuscated decimal/hex escaped bytecode strings
- Invalid `app.json`, mismatched folder `id`, or malformed `.rbxmx`

Run locally before opening your PR:
```bash
python3 tools/build_registry.py --check
```
