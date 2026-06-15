import os
import urllib.request
import subprocess

def main():
    installer_url = "https://npcap.com/dist/npcap-1.80.exe"
    installer_path = "npcap-installer.exe"
    
    print(f"Downloading Npcap installer from {installer_url}...")
    try:
        urllib.request.urlretrieve(installer_url, installer_path)
        print("Download complete. Launching Npcap installer...")
        print("IMPORTANT: Please follow the installer wizard to complete the installation of the Npcap driver.")
        
        # Launch installer
        subprocess.run([installer_path], check=True)
        print("Npcap installation launcher finished.")
    except Exception as e:
        print(f"Error installing Npcap: {e}")
    finally:
        if os.path.exists(installer_path):
            os.remove(installer_path)

if __name__ == "__main__":
    main()
