# Cortensor Hackathon #5 — Local Upstream Bug Reports & Patch Diffs Packet

All 3 bugs below were verified locally against clean upstream clones (`/tmp/cortensor_ref/installer` and `/tmp/cortensor_ref/openminion`), with standalone reproducers failing on unpatched code and passing after applying the corresponding `.patch` in `upstream_patches/`. **Status note:** These are local verified patch diffs and reproducers prepared for upstream PR filing—they have not yet been merged upstream.

---

## 1. `[cortensor/installer]` Cross-User `$HOME` Mismatch, Undefined `$CORTENSOR_LOGS`, and Unchecked `cp` Failures in `upgrade-linux.sh` / `upgrade-osx.sh`

- **Patch**: `0001-fix-upgrade-cross-user-home-and-unchecked-cp.patch`
- **Reproducer**: `repro_01_upgrade_home_mismatch.sh`
- **Problem**:
  - `install-linux.sh` installs under `CORTENSOR_USER=deploy` (`/home/deploy/.cortensor`), whereas `upgrade-linux.sh` hardcodes `$HOME/.cortensor` while still executing `sudo -u deploy mkdir -p ${CORTENSOR_BIN_DIR}`. Running as `root` or `ubuntu` fails with `Permission denied` or writes upgraded scripts into the caller's `$HOME` instead of `/home/deploy/.cortensor/bin` (leaving `cortensor.service` on stale scripts).
  - `upgrade-linux.sh` prints `${CORTENSOR_LOGS}/` without ever defining `CORTENSOR_LOGS`.
  - `upgrade-linux.sh` checks `$?` only after the final `cp` (`stop-linux.sh`), silently ignoring failures in `cp dist/cortensord`, `ln -sfn`, or `start-linux.sh`.
  - `upgrade-osx.sh` reads/writes `$HOME/bin/stop-cortensor.sh` and `$HOME/bin/start-cortensor.sh` without creating `$HOME/bin`, contradicting `install-osx-arm.sh` (`~/.cortensor/bin/`).
- **Fix**: Align `upgrade-linux.sh` on `CORTENSOR_USER=${CORTENSOR_USER:-deploy}`, `CORTENSOR_HOME`, `CORTENSOR_LOGS`; check every file operation explicitly; align `upgrade-osx.sh` on `$HOME/.cortensor/bin/`.

---

## 2. `[cortensor/installer]` Unconditional `.env` Overwrite (Key Loss), Unquoted `$DIR`, and `pkill -f` Self-Termination Risk

- **Patch**: `0002-fix-installer-env-overwrite-and-pkill-self-kill.patch`
- **Reproducer**: `repro_02_env_overwrite_pkill.sh`
- **Problem**:
  - Re-running `install-linux.sh` or `install-osx-arm.sh` unconditionally overwrites `.env` with `dist/.env-example`, wiping node keys and RPC configuration.
  - `upgrade-linux.sh` and `upgrade-osx.sh` run `pkill -f cortensord` / `pkill -f ipfs`, which matches full command lines (including parent shells/editors whose path contains `cortensord` or `ipfs`).
  - `install-linux.sh` uses unquoted `cd $DIR`, breaking on paths containing spaces.
- **Fix**: Guard `.env` copy with `[ ! -f ... ]`, quote `"$DIR"`, and replace `pkill -f` with `pkill -x`.

---

## 3. `[openminion/openminion]` Secret Leakage in `redact_sensitive_text()` for JSON Credentials, Non-OpenAI Token Prefixes, and Base64 Bearer Tokens

- **Patch**: `0003-fix-openminion-redaction-json-keys-tokens-bearer.patch`
- **Reproducer**: `test_repro_03_openminion_redaction.py`
- **Problem**:
  - `_GENERIC_CREDENTIAL_RE` does not match JSON-serialized keys (`{"api_key": "super_secret_12345"}`), returning `0` redactions.
  - Plain-text GitHub (`ghp_`, `github_pat_`), HuggingFace (`hf_`), and Slack (`xox*-`) tokens are not matched by `_OPENAI_KEY_RE`.
  - `_BEARER_TOKEN_RE` omits `+`, `/`, `=` characters, leaving trailing base64/OAuth2 token characters (`+/==`) unredacted.
- **Fix**: Support optional key/value quotes in `_GENERIC_CREDENTIAL_RE`, add `_TOKEN_PREFIX_RE`, and include `[A-Za-z0-9._~+/=-]{10,}` in `_BEARER_TOKEN_RE`.
