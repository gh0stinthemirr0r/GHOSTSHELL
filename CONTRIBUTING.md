# Contributing to GHOSTSHELL

The most useful reports describe the task you were doing, the first unexpected result and a way to reproduce it on a disposable workstation or in a lab. For a suspected vulnerability, follow [SECURITY.md](SECURITY.md) before sharing details.

## Report a bug or propose a change

Search existing issues first. Include the version or commit, operating system and CPU architecture, and whether you used the installer, portable ZIP or a development build. For terminal issues, include the shell and its version. For SSH, include the policy, whether a jump host was involved and which hop failed.

Use fictional hosts, synthetic transcripts and documentation addresses like `192.0.2.14` and `2001:db8::14`. Remove real hostnames, client names, credentials, usernames, internal addresses, identifiers and file paths from examples, filenames and screenshots. Please keep real captures, vault files and production configuration out of issues and pull requests.

For a feature request, use the [feedback portal](https://ghostshell.app/board/) and describe one task that would become easier and how an engineer could tell the feature worked. A configuration change should describe what happens if a device disconnects halfway through.

## Set up a Windows x64 development build

Start from a Git clone with Node.js 24, Yarn Classic 1.x, Python 3, a stable Rust MSVC toolchain and Visual Studio 2022 Build Tools with Desktop development with C++ and a Windows SDK. Use Developer PowerShell for VS 2022. A short checkout path helps with nested native dependencies. See the [developer guide](src/HACKING.md) for the module map and troubleshooting.

Run these commands from the repository root, stopping at any failure. The SSH binding uses the app's TypeScript and RxJS dependencies. Its local package must exist before the Electron app installs its dependencies.

```powershell
Set-Location src
yarn install --frozen-lockfile --ignore-scripts
node ../vendor/russh-napi/build.mjs
yarn install --frozen-lockfile --force
yarn run build
```

The second install applies patches, installs the app and plugin dependencies, fetches Electron and rebuilds native modules. If you change the [SSH binding](vendor/russh-napi/), repeat the binding build and forced install so the app loads the new local package.

### Run with a disposable profile

From `src/`, use a dedicated PowerShell window and a fresh test directory.

```powershell
$lab = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid().ToString())
$env:GHOSTSHELL_CONFIG_DIRECTORY = Join-Path $lab 'config'
$env:GHOSTSHELL_USER_DATA_DIRECTORY = Join-Path $lab 'profile'
New-Item -ItemType Directory -Path $env:GHOSTSHELL_CONFIG_DIRECTORY, $env:GHOSTSHELL_USER_DATA_DIRECTORY -Force | Out-Null
$env:GHOSTSHELL_BUNDLED_PLUGINS_ONLY = '1'
yarn start
```

This separates app configuration and Electron data. Shell startup files, the OS credential store and the network remain accessible under your account. Use a disposable OS account or VM when stronger isolation is needed. The development launcher enables debugging. Use synthetic data and close the development session when finished.

## Test a change

Run the relevant commands from `src/`. The TypeScript test hook handles plugin imports outside Electron.

```powershell
# Example focused checks for SSH policy and path comparisons
node --import ./scripts/test-register.mjs --test ghostshell-ssh/test/securityPolicy.test.ts ghostshell-power/test/pathRuns.test.ts

# Rebuild just the affected package during development
node scripts/build-modules.mjs ghostshell-ssh

# Before submitting, check all packages and the full unit suite
yarn run build
yarn run test:unit
yarn run lint
```

For SSH negotiation changes, build the optional loopback test server before running the suite.

```powershell
cargo build --manifest-path ../vendor/Cargo.toml --locked --release -p pq-testserver
node --import ./scripts/test-register.mjs --test ghostshell-ssh/test/kexNegotiation.test.ts ghostshell-ssh/test/pqTestServer.test.ts
```

The loopback tests share the project's SSH implementation on both ends. Interoperability with a particular appliance requires a separate authorized test. Include skips, warnings and untested platforms in the pull request.

### Optional Windows packaging check

From `src/`, build the elevation helper and stage the built-in plugins after a successful application build. The unsigned preview target requires a preview version in `src/VERSION` and the x64 Visual C++ redistributable files from Visual Studio. Packaging reads the Git commit and working tree status, so use a clone rather than an extracted source archive.

```powershell
MSBuild.exe ghostshell-uac\UAC.sln /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v143 /p:WindowsTargetPlatformVersion=10.0
if ($LASTEXITCODE -ne 0) { throw 'UAC helper build failed' }
Copy-Item -LiteralPath ghostshell-uac\x64\Release\UAC.exe -Destination extras\UAC.exe
node scripts/prepackage-plugins.mjs
npm run build:windows:preview
```

## Submit a pull request

1. Keep the patch focused. Explain the user-visible result and link the relevant issue.
2. Follow [the editor settings](src/.editorconfig). Include a failing case and a regression test for fixes. For UI changes, include a sanitized screenshot or a short manual test.
3. Identify changes to persisted data, migration behavior, network activity, trust decisions or permissions. Explain what happens when an operation fails.
4. Include the commands run and results. Review the final diff for generated packages, local configuration and secrets. Leave release version bumps and published binaries to the release process.

GHOSTSHELL is a fork of [Tabby](https://github.com/Eugeny/tabby). Preserve the Tabby Developers and GHOSTSHELL contributors' copyright notices, the MIT permission notice and applicable third-party notices. The vendored Rust components carry their own licenses.
