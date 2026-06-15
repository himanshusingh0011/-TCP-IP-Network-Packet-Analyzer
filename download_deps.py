import os
import sys
import urllib.request
import zipfile
import shutil

def download_file(url, dest_path):
    print(f"Downloading {url} to {dest_path}...")
    urllib.request.urlretrieve(url, dest_path)

def main():
    thirdparty_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "thirdparty")
    os.makedirs(thirdparty_dir, exist_ok=True)

    # 1. Download cpp-httplib header
    httplib_url = "https://raw.githubusercontent.com/yhirose/cpp-httplib/master/httplib.h"
    httplib_dest = os.path.join(thirdparty_dir, "httplib.h")
    if not os.path.exists(httplib_dest):
        try:
            download_file(httplib_url, httplib_dest)
            print("Successfully downloaded httplib.h")
        except Exception as e:
            print(f"Error downloading httplib.h: {e}")
            sys.exit(1)
    else:
        print("httplib.h already exists.")

    # 2. Download Npcap SDK (needed for Windows builds)
    if os.name == 'nt' or sys.platform.startswith('win'):
        sdk_url = "https://npcap.com/dist/npcap-sdk-1.13.zip"
        sdk_zip = os.path.join(thirdparty_dir, "npcap-sdk-1.13.zip")
        sdk_extract_dir = os.path.join(thirdparty_dir, "npcap-sdk")

        if not os.path.exists(sdk_extract_dir):
            try:
                download_file(sdk_url, sdk_zip)
                print("Extracting Npcap SDK...")
                with zipfile.ZipFile(sdk_zip, 'r') as zip_ref:
                    zip_ref.extractall(sdk_extract_dir)
                os.remove(sdk_zip)
                print("Successfully set up Npcap SDK")
            except Exception as e:
                print(f"Error setting up Npcap SDK: {e}")
                sys.exit(1)
        else:
            print("Npcap SDK already exists.")

        # 3. Download mingw-std-threads for old MinGW threading compatibility
        mingw_threads_dir = os.path.join(thirdparty_dir, "mingw-std-threads")
        os.makedirs(mingw_threads_dir, exist_ok=True)
        
        base_url = "https://raw.githubusercontent.com/meganz/mingw-std-threads/master/"
        files_to_download = [
            "mingw.thread.h",
            "mingw.mutex.h",
            "mingw.condition_variable.h",
            "mingw.shared_mutex.h",
            "mingw.invoke.h"
        ]
        
        for file in files_to_download:
            dest_file = os.path.join(mingw_threads_dir, file)
            if not os.path.exists(dest_file):
                try:
                    download_file(base_url + file, dest_file)
                except Exception as e:
                    print(f"Error downloading {file}: {e}")
                    sys.exit(1)
        print("Successfully set up mingw-std-threads")

    else:
        print("Not on Windows, skipping Windows-specific dependencies.")

if __name__ == "__main__":
    main()
