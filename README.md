# PLCGuard

Tauri desktop workspace containing the Student and TA applications.

## Development

Install Rust, Node.js 22, pnpm 12.15.0, and the platform prerequisites for Tauri 2.

```sh
pnpm install --frozen-lockfile
pnpm student
pnpm ta
```

## CI builds

Push a commit whose message contains `[build]` to build both applications:

```sh
git commit -m "Describe the change [build]"
git push
```

The message of the last commit in the push controls the build. Pushes without
`[build]` skip the build jobs. Pull requests and tags do not trigger builds.

GitHub Actions tests the Rust engines and builds installers for Windows x64,
Linux x64, macOS Apple Silicon, and macOS Intel. Download the four
`plcguard-*` artifacts from the successful workflow run; each includes Student
and TA installers. Artifacts are retained for 30 days. Installers are unsigned.

Inspect and download builds with GitHub CLI:

```sh
gh run list --workflow build.yml
gh run view RUN_ID
gh run download RUN_ID
```

Local release builds: `pnpm build:student` and `pnpm build:ta`.
