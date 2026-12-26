# Changelog

## [1.18.1](https://github.com/guneet-xyz/obscuro/compare/v1.18.0...v1.18.1) (2026-12-26)


### Bug Fixes

* **deps:** bump golang.org/x/crypto from 0.61.0 to 0.62.0 ([#82](https://github.com/guneet-xyz/obscuro/issues/82)) ([13e2d9f](https://github.com/guneet-xyz/obscuro/commit/13e2d9f666cb6834c85f5c6573d2653b05db7336))

## [1.18.0](https://github.com/guneet-xyz/obscuro/compare/v1.17.1...v1.18.0) (2026-12-22)


### Features

* **import:** support stdin, selective key picker, --skip-empty, and sanitized errors ([#97](https://github.com/guneet-xyz/obscuro/issues/97)) ([86fc7a1](https://github.com/guneet-xyz/obscuro/commit/86fc7a1916af4a597cdcb2ab4ef312517d8fde80))
* **set:** add overwrite protection, --multiline, --editor, --raw, and interactive multi-secret entry ([#98](https://github.com/guneet-xyz/obscuro/issues/98)) ([8157ff7](https://github.com/guneet-xyz/obscuro/commit/8157ff74830ac57b5bd355439c68a820963605ee))


### Bug Fixes

* **edit:** fix TTY hang, support $VISUAL/$EDITOR args, signal cleanup, and newline fidelity ([#93](https://github.com/guneet-xyz/obscuro/issues/93)) ([4246add](https://github.com/guneet-xyz/obscuro/commit/4246add92a29f98f65da5e750b45c1cd12cbbd31)), closes [#90](https://github.com/guneet-xyz/obscuro/issues/90)
* **tty:** open /dev/tty read-write and add inline Bubble Tea secret prompt ([#94](https://github.com/guneet-xyz/obscuro/issues/94)) ([695ebff](https://github.com/guneet-xyz/obscuro/commit/695ebffcaed45ffa0463b3f769d348f81fe5505e))
* Wave 8 follow-ups (edit/set output parity, import --skip-empty hint, cross-OS vet in CI, docs, test hygiene) ([#100](https://github.com/guneet-xyz/obscuro/issues/100)) ([b9fff6f](https://github.com/guneet-xyz/obscuro/commit/b9fff6f657344aab08e5771bbd8f0f291748183e))

## [1.17.1](https://github.com/guneet-xyz/obscuro/compare/v1.17.0...v1.17.1) (2026-12-16)


### Bug Fixes

* **upgrade:** migrate repo, Cosign identity, Go module path, and docs to guneet-xyz/obscuro ([#80](https://github.com/guneet-xyz/obscuro/issues/80)) ([64dac18](https://github.com/guneet-xyz/obscuro/commit/64dac18883164a488ad10ee7ce5835e1b3140e3f))
* **website:** patch semver ReDoS alert, update safe deps, and group React updates ([#77](https://github.com/guneet-xyz/obscuro/issues/77)) ([cbaf392](https://github.com/guneet-xyz/obscuro/commit/cbaf3921cc7fef4fd2b419ed0eafc463e2d1b20b))

## [1.17.0](https://github.com/cranklabs/obscuro/compare/v1.16.0...v1.17.0) (2026-12-16)


### Features

* **dist:** add fail-closed cosign verification to install.sh and publish official Agent Skill ([#60](https://github.com/cranklabs/obscuro/issues/60)) ([2b75b79](https://github.com/cranklabs/obscuro/commit/2b75b79e13735cc8d28817e907bd32ec07838c30))


### Bug Fixes

* **crypto:** enforce strict v2 ciphertext policy in mv and rekey ([#76](https://github.com/cranklabs/obscuro/issues/76)) ([bb016ba](https://github.com/cranklabs/obscuro/commit/bb016baaf90d43682656e6e3c1b9c24144e8b959))
* **deps:** bump github.com/charmbracelet/bubbles from 1.0.0 to 1.0.1 ([#66](https://github.com/cranklabs/obscuro/issues/66)) ([c14a261](https://github.com/cranklabs/obscuro/commit/c14a261612a4a69bfca4594258036d4fb26cad2b))
* **deps:** bump github.com/charmbracelet/bubbletea from 1.3.10 to 1.3.11 ([#68](https://github.com/cranklabs/obscuro/issues/68)) ([ee79f92](https://github.com/cranklabs/obscuro/commit/ee79f9226f0b049a28488d609894670e72f2108e))
* **deps:** bump github.com/charmbracelet/lipgloss from 1.1.0 to 1.1.1 ([#64](https://github.com/cranklabs/obscuro/issues/64)) ([2d72990](https://github.com/cranklabs/obscuro/commit/2d7299082f5e0829070f26e6d2997a01afc35c73))
* **deps:** bump github.com/mattn/go-isatty from 0.0.22 to 0.0.24 ([#69](https://github.com/cranklabs/obscuro/issues/69)) ([59b84bd](https://github.com/cranklabs/obscuro/commit/59b84bd0c152ae76a1121187b320c3b8a0fe4fbe))
* **deps:** bump github.com/zalando/go-keyring from 0.2.8 to 0.2.9 ([#67](https://github.com/cranklabs/obscuro/issues/67)) ([7ed9173](https://github.com/cranklabs/obscuro/commit/7ed91732f3a95ae1bbdd86b4f246e569b3608190))

## [1.16.0](https://github.com/cranklabs/obscuro/compare/v1.15.0...v1.16.0) (2026-12-15)


### Features

* **cli:** add --json output to list and auth status and make empty list script-safe ([#51](https://github.com/cranklabs/obscuro/issues/51)) ([b8d084b](https://github.com/cranklabs/obscuro/commit/b8d084be951c65b495bea7c71b6f91f36fb69a69))
* **crypto:** add strict v2-only AAD enforcement and migrate --json/--exit-code/--enforce-v2 ([#50](https://github.com/cranklabs/obscuro/issues/50)) ([e87aadb](https://github.com/cranklabs/obscuro/commit/e87aadb44f2a4f212abb52407f427308fcb371e3))
* **inject:** add passwordless --check validation and skip auth when no placeholders exist ([#45](https://github.com/cranklabs/obscuro/issues/45)) ([8da471d](https://github.com/cranklabs/obscuro/commit/8da471d657f3a9a30f0928e7be41c4380cdd4f47))
* **keys:** add AAD-safe obscuro mv and namespace delete commands ([#48](https://github.com/cranklabs/obscuro/issues/48)) ([1b7a035](https://github.com/cranklabs/obscuro/commit/1b7a035df8a0cf30fb3bcd3ae7d308a23b16fd38))
* **rekey:** add obscuro rekey command to rotate master password and salt ([#49](https://github.com/cranklabs/obscuro/issues/49)) ([aec70b1](https://github.com/cranklabs/obscuro/commit/aec70b16b541971d64a53c03773381e211067e8e))
* **set:** add in-process secret generation via --generate ([#46](https://github.com/cranklabs/obscuro/issues/46)) ([38d372e](https://github.com/cranklabs/obscuro/commit/38d372e5c91ad370a75d726974bba6d436ba6ec0))


### Bug Fixes

* **cli:** skip update check on completion/piped commands and add dynamic shell completions ([#52](https://github.com/cranklabs/obscuro/issues/52)) ([b6fc1c5](https://github.com/cranklabs/obscuro/commit/b6fc1c57965eb689582534e317d0a5d24aa440d0))
* **init:** honor --password-file and OBSCURO_PASSWORD for headless init ([#43](https://github.com/cranklabs/obscuro/issues/43)) ([cc90b1a](https://github.com/cranklabs/obscuro/commit/cc90b1a3872962deec49e2b09e24c426d5505aed))
* **run:** strip OBSCURO_PASSWORD from child env, add --no-override, and silence child exit error ([#47](https://github.com/cranklabs/obscuro/issues/47)) ([0bb6530](https://github.com/cranklabs/obscuro/commit/0bb65302aaa695193fd1c443f801fb0be8f81328))

## [1.15.0](https://github.com/cranklabs/obscuro/compare/v1.14.0...v1.15.0) (2026-12-15)


### Features

* **migrate:** add obscuro migrate command to upgrade legacy v1 vaults to v2 AAD ([#30](https://github.com/cranklabs/obscuro/issues/30)) ([644eb04](https://github.com/cranklabs/obscuro/commit/644eb04dbb974a177027b9adc9fe625e3b0a243c))

## [1.14.0](https://github.com/cranklabs/obscuro/compare/v1.13.1...v1.14.0) (2026-12-15)


### Features

* **crypto:** bind AES-256-GCM ciphertexts to namespace and key via v2 AAD format ([#28](https://github.com/cranklabs/obscuro/issues/28)) ([f15eefd](https://github.com/cranklabs/obscuro/commit/f15eefd4cf39bebc5c634ac1c51e75b2cf674e9c))


### Bug Fixes

* **auth:** clear managed password files and reject relative pwfile config dirs ([#22](https://github.com/cranklabs/obscuro/issues/22)) ([0bba12c](https://github.com/cranklabs/obscuro/commit/0bba12c2e1d4853a46cadb3ddfd7538a58b81843))
* **inject:** perform single-pass placeholder replacement to prevent double-substitution ([#23](https://github.com/cranklabs/obscuro/issues/23)) ([136568f](https://github.com/cranklabs/obscuro/commit/136568fa3d4377d139585e789033c0dc2b3153ac))
* **upgrade:** point installer and upgrader to cranklabs/obscuro and fail closed on cosign errors ([#24](https://github.com/cranklabs/obscuro/issues/24)) ([e33157a](https://github.com/cranklabs/obscuro/commit/e33157a292b0fd833d8c0542d3960fa156b32809))

## [1.13.1](https://github.com/cranklabs/obscuro/compare/v1.13.0...v1.13.1) (2026-12-10)


### Bug Fixes

* **deps:** update Go toolchain and golang.org/x dependencies ([#10](https://github.com/cranklabs/obscuro/issues/10)) ([e9dc5be](https://github.com/cranklabs/obscuro/commit/e9dc5be19c55959133ace97a3678199da6caf68c)), closes [#9](https://github.com/cranklabs/obscuro/issues/9)
