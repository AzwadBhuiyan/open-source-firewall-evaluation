# Lab virtual machine image

The attacker machine is a Kali Linux VM that every team member used, so all tests ran under the same conditions. The image is 6.7 GB, which is too large for GitHub, so it is hosted on Google Drive.

**Download (view access):** https://drive.google.com/drive/folders/1AhUa9N-7B3u05HO5ayLV2-FavpBYCyF3?usp=sharing

Google Drive shows a "can't scan for viruses" warning for large files. Choose "Download anyway".

## Import it into VirtualBox

1. Open VirtualBox and choose **File > Import Appliance**.
2. Select `Kali-Linux.ova` and check the suggested RAM and CPU settings. Give it at least 2 GB of RAM.
3. Under **MAC Address Policy**, choose to generate new MAC addresses.
4. After the import, open **Settings > Network** and attach the adapter to a **Host-only Adapter**.
5. Put the target server on the same host-only network, then set its address in `REMOTE_HOST` at the top of the test script.

Keep the VM on the host-only network while testing, so that no attack traffic leaves your machine. The login is not published here.
