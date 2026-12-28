# About Tools

> **Virus App** is a tool designed to scan the contents of application files, such as game mods or other modified apps. This scanning system inspects internal files inside the app to detect malware, ransomware, and other viruses. If a virus is detected, the exact location and name of the `.dex` file will be shown if none is found, it will not be displayed.
---
> **Virus App** ini merupakan tool pemindai isi aplikasi, seperti game mods atau aplikasi mods lainnya. Sistem pemindaian ini mengecek file-file di dalam aplikasi untuk mendeteksi adanya virus malware, ransomware, dll. Jika terdeteksi ada virus maka akan diberitahu posisi nama file `.dex`-nya, kalau tidak ada maka tidak akan disebutkan.

# Installation ( Termux )

```
pkg update && pkg upgrade -y
```
```
pkg install git clamav aapt coreutils unzip -y
```
```
freshclam
```
```
git clone https://github.com/Boiescylosh/VirusApp
```
```
cd VirusApp
```
```
bash VirusApp.sh
```

# Installation ( WSL )

```
sudo apt update && sudo apt upgrade -y
```
```
sudo apt install git clamav aapt unzip coreutils -y 
```
```
sudo freshclam
```
```
git clone https://github.com/Boiescylosh/VirusApp
```
```
cd VirusApp
```
```
bash VirusApp.sh
```
---
**If There's an Error**
- sudo apt install aapt -y

# Installation (Linux)

Ubuntu / Debian / Mint / Kali / WSL

```
sudo apt update
```
```
sudo apt install git clamav aapt unzip coreutils -y
```
```
sudo freshclam
```
```
git clone https://github.com/Boiescylosh/VirusApp
```
```
cd VirusApp
```
```
bash VirusApp.sh
```
---
**If There's an Error**
- sudo apt install aapt -y

# Preview Virus Detected

* **Infected Internal Files:**
  * **File:** `classes2.dex`
  * **Threat:** `Android.Trojan.Banker-84920`

* **Suspicious Endpoints:**
  * **File:** `classes2.dex`
  * **URL:** `api.telegram.org/bot712345678:AAHxyzContohToken`
