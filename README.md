# VMware VM control for DeepSeek Harness

Give DeepSeek Harness (DSH) direct access to local VMware Workstation virtual machines: power control, snapshots, shell commands through VMware Tools, file transfer, and guest screenshots.

Tested with **DeepSeek Harness 0.3.0-rc.5**, **VMware Workstation 17.6.4 Pro**, and an Ubuntu 22.04 guest with open-vm-tools.

## Tools

| Tool | What it does |
|---|---|
| `vm_list` | Finds VMs in the configured folders and reports id, display name, state (`running`, `paused`, `suspended`, or `stopped`), guest OS, and `.vmx` path. |
| `vm_power` | `start`, `shutdown`, `power_off`, `suspend`, `pause`, `unpause`, and `reset`. Start is headless by default; `gui: true` requests the Workstation console. |
| `vm_snapshot` | List, create, revert, and delete snapshots. |
| `vm_guest_exec` | Run a shell command in a running guest through VMware Tools and return the exit code, stdout, and stderr. Supports `sh` and `bash` on Linux and `cmd` on Windows guests. |
| `vm_file_transfer` | Copy one file between the host and a running guest (`to_guest` / `from_guest`). |
| `vm_screenshot` | Save the running guest's console screen to a PNG on the host. |

The tools are registered in the calling tool scope; no Agent preset edits are needed. Disabling the bundle removes the tools.

## Requirements

- A Windows host with VMware Workstation and its `vmrun.exe` installed. Other host platforms have not been tested.
- For `vm_guest_exec`, `vm_file_transfer`, and `vm_screenshot`: a running guest with VMware Tools available to `vmrun`.
- A guest login name plus its password in the DSH credential store. These VIX operations use guest credentials even for a screenshot.
- DSH `^0.3.0-rc.5` (declared in `engines.dsh`). This source checkout has no runtime npm dependencies and needs no build step.

## Install

From GitHub:

```sh
dsh plugin --profile <profile> add github:wanghaochen233/dsh-vmware-control
```

Or add a local checkout from **Plugins → Add plugin**. The package is not published on npm; the GitHub source is the supported install path.

## Configure

This is a host-only bundle and does not export a settings form. Put configuration in your profile's `cordis.patch.yml` as a `vm-control` override row. Loader overrides replace the **whole** `config` value rather than merging it, so include every field you need each time.

```yaml
- id: vm-control
  name: '@local/dsh-vmware-control'
  config:
    vmrunPath: 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
    vmRoots:
      - 'D:\VMs'
    vmPaths: []
    guestUser: ''
    guestPasswordRef: DSH_VM_GUEST_PASSWORD
    guestAccounts:
      'ubuntu-dev':
        user: ubuntu
        passwordRef: DSH_VM_GUEST_PASSWORD
    scanDepth: 4
    commandTimeoutMs: 120000
    lifecycleTimeoutMs: 180000
    copyTimeoutMs: 60000
    maxOutputChars: 60000
    screenshotDir: 'D:\dsh-vmware-control\screenshots'
```

Reload the profile after editing (disable and re-enable the bundle in Plugins, or restart DSH). To locate a VM outside the scanned folders, pass its absolute `.vmx` path directly to a `vm_*` tool.

### Configuration fields

| Field | Default | Notes |
|---|---|---|
| `vmrunPath` | empty; searches `DSH_VMRUN_PATH`, PATH, common Workstation folders, and a few local conventions | Full path to `vmrun.exe`. |
| `vmRoots` | `[]` | Folders scanned recursively for `.vmx` files up to `scanDepth`. |
| `vmPaths` | `[]` | Extra `.vmx` paths outside `vmRoots`. |
| `guestUser` | empty | Default guest login. Required for guest tools unless matched by `guestAccounts`. |
| `guestPasswordRef` | `DSH_VM_GUEST_PASSWORD` | Name of a DSH credential-store reference, not the password. |
| `guestAccounts` | `{}` | Per-VM `user` + `passwordRef`. Keys may be a VM id, display name, or absolute `.vmx` path. |
| `scanDepth` | `4` | Folder recursion depth, 0–12. |
| `commandTimeoutMs` | `120000` | `vm_guest_exec` command timeout. |
| `lifecycleTimeoutMs` | `180000` | Timeout for power, snapshot, and screen-capture calls. |
| `copyTimeoutMs` | `60000` | Timeout for one file copy. |
| `maxOutputChars` | `60000` | Per-stream output cap returned by `vm_guest_exec`. |
| `screenshotDir` | `%TEMP%\dsh-vm-control\screenshots` | Where screenshot PNGs are saved. |

### Guest credentials

Put the password under `refs` in the DSH credential file (`%USERPROFILE%\.dsh\.credentials.yaml`, or `$DSH_HOME/.credentials.yaml`), or provide that reference in the environment used to launch DSH:

```yaml
refs:
  DSH_VM_GUEST_PASSWORD: "replace-with-the-guest-password"
```

Keep the password out of `cordis.patch.yml` and chat logs. The credential is resolved per call, so rotating the ref takes effect on the next tool call. The plugin reads the guest user and password only while running a guest operation and never includes the password in tool output.

## Examples

- "List the VMware VMs and tell me whether the Ubuntu dev VM is running."
- "Start `ubuntu-dev` headlessly, then run `uname -a` and `whoami` inside it."
- "Create a snapshot called `before-upgrade`, then show me the snapshot list."
- "Copy `C:\work\config.yaml` to `/home/ubuntu/config.yaml` in the guest and verify it."
- "Take a screenshot of the running VM and show me the saved PNG."

The `vm` argument accepts a `vm_list` id, the VM display name, or an absolute `.vmx` path.

## Safety and limitations

- **Destructive operations have no confirmation dialog in this plugin.** `power_off`, `reset`, and snapshot `revert`/`delete` can discard unsaved guest state or snapshots. The active DSH permission policy decides whether a call is allowed; create backups or snapshots before risky work.
- The plugin does not elevate Windows privileges and does not run `sudo` for you. Guest commands run with the privileges of the configured guest user; explicitly use `sudo` inside a command when the guest account permits it.
- `vmrun` receives the guest password as a `-gp` command-line argument while the operation runs. The plugin never prints or logs the value, but another process running as the same host user could inspect it at that moment. Use a trusted local account and guest credentials scoped to this purpose.
- Guest command output is captured through temporary files in the guest (`/tmp` on Linux, `C:\Windows\Temp` on Windows) and then copied to a temporary host folder. A timeout kills the host-side `vmrun` call but may leave a guest process or temp file behind.
- `vm_guest_exec` runs commands synchronously; there is no background-job, interactive TTY, or mouse/keyboard API. Linux `sh`/`bash` was exercised against a real guest; the Windows `cmd` path is covered only by mocked tests so far.
- `vm_screenshot` uses a credential-bearing VIX call. Starting a VM with `gui: true` may fail if the host has no interactive Workstation session; default headless start is the supported path.
- `pause` is detected from the newest pause/resume transition in the VM's current `vmware.log`; if that log is missing or unreadable a paused VM can be reported as `running`. In that case call `unpause` if guest operations do not start.
- Only existing VMware Workstation VMs are managed. Creating, cloning, or deleting VMs is not supported; VirtualBox, Hyper-V, and QEMU are not supported.
- Snapshots and running VMs consume disk and host resources. Screenshot files are not deleted automatically.

## Development

```sh
node --check index.js
node --test test/*.test.mjs
```

The unit tests use an injected fake `vmrun` and credential service. They cover VMX and output decoding, VM resolution, state reporting, power arguments, snapshots, guest command capture, bidirectional file transfer, screenshots, shell quoting, and secret redaction. A real VMware smoke test covered VM listing, headless power and pause handling, snapshot recovery, a real guest shell command, `sudo` inside the guest, file round-trips with SHA-256 verification, screenshots, and graceful shutdown.

## License

MIT
