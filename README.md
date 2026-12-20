# phone-mover

`phone-mover` is a small Termux command-line uploader for 139 Yun personal
cloud. It encrypts a local file before it leaves the device, uploads directly
to 139, and can poll the 139 file list until the object is visible. It does not
log in to or require an OpenList server.

The program uses the repository's `encryptcore` V2 content format. The default
algorithm is `aesctr`, and V2 encrypted objects have a 32-byte header. The
default `aesctr` header is identified by `AECTR2`.
The 139 create request receives the exact encrypted byte count and SHA-256
digest. A temporary encrypted file is used so the digest can be computed before
the multipart upload without keeping the full object in memory.

## Build for Termux

```sh
GOOS=android GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags='-s -w' -o phone-mover ./
adb push phone-mover /data/local/tmp/phone-mover
```

## Credentials

139 authorization is the base64 value used after `Basic` by the 139 web client.
Store it in a file with mode `0600`. The tool never prints authorization values,
encryption passwords, request headers, or upload URLs.

```sh
mkdir -p "$HOME/.config/phone-mover"
chmod 700 "$HOME/.config/phone-mover"
chmod 600 "$HOME/.config/phone-mover/139-authorization"
chmod 600 "$HOME/.config/phone-mover/encryption-password"
```

The `--storage-config` option can be used instead of
`--authorization-file`. It accepts JSON with an `authorization` property and
an optional `personal_cloud_host` property. A refreshed authorization is
written back to the selected credential source with mode `0600`.

```json
{
  "authorization": "<base64-authorization>",
  "personal_cloud_host": "https://yun.139.com"
}
```

## Upload

```sh
phone-mover upload \
  --input "$1" \
  --authorization-file "$HOME/.config/phone-mover/139-authorization" \
  --encryption-password-file "$HOME/.config/phone-mover/encryption-password" \
  --remote-path '移动云盘192/encrypt/example.bin'
```

`--remote-path` is resolved below the 139 personal-cloud root. Intermediate
folders are listed and created when needed. A leading slash is optional. The
final path component is the uploaded file name. Path components `.` and `..`
are rejected after normalization.

The command prints a single completion line on stdout. Upload progress and
remote status lines go to stderr, so a script can capture the completion result
without exposing credentials. By default it waits for the remote file and
checks the listed size plus the 32-byte `AECTR2` header with a range request
when `aesctr` is selected.

Useful flags include

* `--storage-config FILE` for a JSON credential/config file
* `--personal-cloud-host URL` to skip 139 route discovery
* `--encryption-type aesctr|chacha20|rc4md5`
* `--part-size BYTES` to override the adaptive 139 part size
* `--poll-interval DURATION` and `--poll-timeout DURATION`
* `--no-wait` to return after multipart upload completes
* `--verify-remote=false` to skip the post-poll AECTR2 range check

## Batch upload

`batch` reads a JSON task definition and executes tasks one at a time. Each
task uses the same encryption, direct 139 upload, remote polling, and optional
remote verification flow as `upload`. A failed task is reported and the next
task still runs. The command exits with status `1` when any task fails.

Credentials and the encryption password are supplied through the existing
protected files. They are not accepted in the task definition.

```sh
phone-mover batch \
  --tasks ./phone-mover-tasks.json \
  --storage-config "$HOME/.config/phone-mover/139-storage.json" \
  --encryption-password-file "$HOME/.config/phone-mover/encryption-password"
```

The task file can use an object with a `tasks` array, or the array itself.
Relative `input` paths are resolved from the task file's directory. Duration
overrides use Go duration strings such as `"10s"` or `"5m"`.

```json
{
  "tasks": [
    {
      "name": "first-video",
      "input": "./video-01.mp4",
      "remote_path": "移动云盘192/encrypt/video-01.bin",
      "encryption_type": "aesctr",
      "poll_interval": "1s",
      "poll_timeout": "30m",
      "verify_remote": true
    },
    {
      "input": "/data/local/tmp/video-02.mp4",
      "remote_path": "移动云盘192/encrypt/video-02.bin",
      "no_wait": true
    }
  ]
}
```

Top-level flags provide defaults. A task can override `encryption_type`,
`part_size`, `poll_interval`, `poll_timeout`, `no_wait`, and `verify_remote`.
Successful task records and one final `batch_summary` line are written to
stdout. Progress and failed-task details are written to stderr.

On Termux, `termux-upload.sh INPUT REMOTE_PATH` keeps the single-upload
shortcut. `termux-upload.sh batch TASKS_JSON` uses the same protected config
files for a batch submission.

The direct-upload client uses `223.5.5.5` and `8.8.8.8` for hostname resolution
by default, regardless of the device's `/etc/resolv.conf`. Set
`PHONE_MOVER_DNS` to a comma-separated list of literal IPv4 or IPv6 addresses,
with an optional port, when the network requires different DNS servers.
Hostnames are rejected. These explicit DNS queries bypass Android Private DNS
and split-DNS settings.

No `--base-url`, OpenList username, OpenList password, or OpenList login flags
are supported. The old OpenList task polling flow is not used.
