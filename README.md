<p align="center">
  <img src="media/banner.svg" width="100%" alt="Damn SFTP: a damn simple SFTP server and a damn fast SFTP client for Windows">
</p>

<p align="center">
  <a href="https://github.com/esmith443/Damn-SFTP/releases/latest"><img src="https://img.shields.io/github/v/release/esmith443/Damn-SFTP?style=for-the-badge&label=release&color=22D3EE&labelColor=080D14" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Windows-10_%7C_11-22D3EE?style=for-the-badge&labelColor=080D14" alt="Windows 10 | 11">
  <img src="https://img.shields.io/badge/C%2B%2B-20-22D3EE?style=for-the-badge&labelColor=080D14" alt="C++20">
  <img src="https://img.shields.io/badge/dependencies-none-FBBF24?style=for-the-badge&labelColor=080D14" alt="No dependencies">
  <img src="https://img.shields.io/badge/size-under_1_MB_each-FBBF24?style=for-the-badge&labelColor=080D14" alt="Under 1 MB each">
</p>

<p align="center">
  <b>Sharing a folder shouldn't need a config file. Moving one shouldn't leave your PC idle.</b><br>
  Damn Simple SFTP Server shares a file or folder in a few clicks.<br>
  Damn Fast SFTP Client downloads and uploads over many connections at once.
</p>

| Damn Simple SFTP Server | Damn Fast SFTP Client |
| :---: | :---: |
| <img src="assets/screenshots/server.png" alt="Server window showing one client with 17 connections and live speed"> | <img src="assets/screenshots/client.png" alt="Client window after a finished transfer, with the Download and Upload buttons"> |
| Pick a folder, press **Start**, copy the address. | Paste the address, then download files or drop yours in. |

<p align="center">
  <a href="https://github.com/esmith443/Damn-SFTP/releases/latest/download/Damn-Simple-SFTP-Server.exe"><img src="https://img.shields.io/badge/download-server-FBBF24?style=for-the-badge&labelColor=080D14" alt="Download the server"></a>
  <a href="https://github.com/esmith443/Damn-SFTP/releases/latest/download/Damn-Fast-SFTP-Client.exe"><img src="https://img.shields.io/badge/download-client-22D3EE?style=for-the-badge&labelColor=080D14" alt="Download the client"></a>
</p>

Use them together, or use either one with other SFTP software. Each app is a single file: download it
and run it. The apps aren't code-signed, so Windows may show a SmartScreen warning the first time.

<img src="media/h-server.svg" width="100%" alt="01 The server">

1. Choose a file or folder, or drop one on the window.
2. Check the port, user name and password. A random password is filled in the first time.
3. Press **Start**, then **Copy** to get an address like `sftp://alex@192.168.1.20:2222`.

- **Read-only by default.** Uploading, renaming and deleting are behind one checkbox.
- **Firewall handled.** It can open the port while the server runs and close it again when you stop, only for the type of network you're on.
- **See who's connected.** Each IP address gets one row with its connections, totals and live speed.
- **History.** People who leave stay listed until you clear them or close the app.
- **Kick.** Drops everyone at an IP address and blocks it for five minutes.

<img src="media/h-client.svg" width="100%" alt="02 The client">

1. Paste an `sftp://` address, or type the server, port and user.
2. Enter the password and press **Connect**.
3. **Download:** select files or folders and press **Download**. Select nothing to get the whole folder.
4. **Upload:** press **Upload…**, or drop files and folders on the window. They go into the folder you have open.

- **Big files are split** across connections, and small files move side by side, in both directions.
- **Dropped connections recover.** The missing pieces are sent or fetched again, and a transfer waits up to 10 minutes for a lost server to come back.
- **Nothing gets overwritten by surprise.** Identical files are skipped. Downloads are saved next to a different file with the same name, and uploads ask whether to replace it or keep both.
- **No half-finished files.** An upload only gets its real name once every byte has arrived, and a file being replaced is kept until then.
- **Read-only servers are explained.** The upload button tells you when you can't write to a folder, and what to change.
- **Live progress** with speed, files, connections and time left.
- **You choose the number of connections**, from 1 to 32, or leave it on Auto.

<img src="media/h-speed.svg" width="100%" alt="03 Speed">

<p align="center">
  <b>About 70% faster than OpenSSH <code>sftp</code> on a single large file.</b>
</p>

**Where the speed comes from**

- One thread per connection, so encryption is spread over the CPU cores.
- Many large blocks are requested or sent ahead of time, so distance costs much less.
- AES-GCM through Windows' own hardware-accelerated crypto.
- Data is decrypted in place instead of being copied around.

<img src="media/h-security.svg" width="100%" alt="04 Security">

| | |
| --- | --- |
| **In transit** | File names, contents and passwords are encrypted. Your IP address, the port and the amount of data are still visible to the network. |
| **Server identity** | The client asks on the first visit, remembers the server's key and warns you if it ever changes. |
| **Saved passwords** | Encrypted by Windows for your user account. The client only saves one if you tick **Remember**. |
| **Password guessing** | Ten different wrong passwords block an IP address for 10 minutes. |
| **Shared folder** | Visitors can't reach anything outside it, and links that lead elsewhere are hidden. |
| **Downloads** | File names from a server are cleaned up, so they can't write outside your download folder. |

> [!IMPORTANT]
> The SSH and SFTP code was written for this project on top of Windows' built-in cryptography.
> It has not been independently audited. Use a strong password, and think twice before leaving the
> server open to the whole internet.

<img src="media/h-limits.svg" width="100%" alt="05 Good to know">

- **Passwords only.** Key-file login isn't supported.
- **No Ed25519 host keys.** The client needs the server to offer an ECDSA P-256 or RSA key.
- **Uploading needs write access.** On Damn Simple SFTP Server, share a folder and tick **Allow write access** before you press **Start**.
- **One user per server**, with up to 64 connections in total. If a server refuses some logins, pick fewer connections in the client.
- **Tested on Windows 10**, mostly with the two apps together. The client was also tested with OpenSSH's file transfer server; others should work but haven't been tested.

<img src="media/h-build.svg" width="100%" alt="06 Build from source">

Install [Visual Studio](https://visualstudio.microsoft.com/downloads/) with the **Desktop development with C++** workload, then:

```powershell
git clone https://github.com/esmith443/Damn-SFTP.git
cd Damn-SFTP
.\build.bat
.\client\build.bat
```

Both apps land in the main folder: `Damn Simple SFTP Server.exe` and `Damn Fast SFTP Client.exe`.
Copy them anywhere; there's no installer and no runtime to add.

| Folder | What's inside |
| --- | --- |
| `src` | The server, plus the SSH transport both apps share |
| `client/src` | The client: connection, download and upload engines, and window |

Released under the [MIT License](LICENSE): use it, change it and share it, just keep the copyright notice.

<p align="center"><sub>Damn simple. Damn fast. That's it.</sub></p>
