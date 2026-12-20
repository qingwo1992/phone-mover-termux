# phone-mover

这是 Termux 上运行的 OpenList 流式加密上传程序。它复用了现有 Python mover 中确认过的接口调用方式，并直接使用同一仓库 `alist-encrypt-go/shared/encryptcore` 生成兼容的 V2 `AECTR2` 文件。

当前版本使用 `NewLatestContentEncryptor` 生成 V2 加密流，默认算法是 `aesctr`。每个上传文件会增加 32 字节 V2 文件头，上传的 `Content-Length` 会按加密后的长度发送。

编译交叉构建

```sh
GOOS=android GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o phone-mover ./
adb push phone-mover /data/local/tmp/phone-mover
```

Termux 中的调用示例

```sh
phone-mover upload \
  --input "$1" \
  --base-url 'http://192.168.1.15:8459' \
  --username-file "$HOME/.config/phone-mover/username" \
  --password-file "$HOME/.config/phone-mover/openlist-password" \
  --encryption-password-file "$HOME/.config/phone-mover/encryption-password" \
  --remote-path '/移动云盘192/encrypt/example.bin'
```

远端路径需要由调用脚本按项目约定生成。若需要兼容旧 mover 的文件名规则，可以继续调用仓库中的 `encrypt-tool name`，或后续把 `EncodeName` 接入此程序。

密码文件应设置为 `chmod 600`。程序不会打印密码或 Authorization token。

也可以使用仓库里的 `termux-upload.sh`。先设置 `OPENLIST_BASE_URL`，然后运行 `./termux-upload.sh INPUT REMOTE_PATH`。
