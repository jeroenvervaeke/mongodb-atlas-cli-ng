# Changelog

All notable changes to this project will be documented in this file.

## [0.5.0] - 2027-01-02

### 🚀 Features

- *(wasi)* Support wasm32-wasip3 behind a `wasi` feature ([#78](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/78))
- *(config)* [**breaking**] Load config versions 1 and 2 ([#80](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/80))
- *(atlas)* Allow an operation to send request headers ([#90](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/90))
- *(macros)* [**breaking**] Parse the `#[operation]` arguments with darling ([#94](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/94))

### 🐛 Bug Fixes

- *(secrets)* Reject keychain commands that `security -i` would split ([#91](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/91))

### 🚜 Refactor

- [**breaking**] Replace chrono with jiff ([#92](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/92))

### ⚙️ Miscellaneous Tasks

- Build and test wasm32-wasip3 ([#83](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/83))

## [0.4.0] - 2026-11-18

### 🚀 Features

- *(config)* [**breaking**] Support atlas-cli-core config version 3 ([#67](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/67))

### ⚙️ Miscellaneous Tasks

- *(release)* Migrate to release-plz ([#68](https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/pull/68))

## [0.3.0] - 2026-09-10

### 🐛 Bug Fixes

- *(secrets)* Stop macOS keychain re-prompts and match go-keyring on every OS (#52)

### 🚜 Refactor

- *(secrets)* Introduce domain newtypes for secret storage (#54)
## [0.2.0] - 2026-03-11

### 🚀 Features

- *(macros)* Add `#[operation]` proc-macro for declarative Atlas API operations (#17)
## [0.1.0] - 2026-03-04

### 🚀 Features

- Added atlas::AtlasClient (#14)
## [0.0.4] - 2026-02-18

### 🐛 Bug Fixes

- Install libdbus-1-dev in publish-to-crates-io job
## [0.0.3] - 2026-02-18

### 🚀 Features

- Added support for config loading and cli paths
- Implemented legacy secure store
- Implemented secret store using keystore
- Verified secret store on linux
- Added tower authentication

### 🐛 Bug Fixes

- Build issues on non-macos platforms
- Rebase before push in release workflow to avoid rejection from concurrent commits

### ⚙️ Miscellaneous Tasks

- Added README.md/LICENSE + updated Cargo.toml config
- Renamed cli/repository
- Update readme after publishing to crates.io
- Setup git cliff and generated changelog
- Add GitHub Actions workflows and dependabot config (#2)
