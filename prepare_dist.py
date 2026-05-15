import os
import subprocess
import sys

def prepare_bundled_python():
    print("Preparing bundled Python environment...")
    
    python_dir = os.path.abspath("python")
    if not os.path.exists(python_dir):
        print("Error: 'python' directory not found.")
        return

    # 1. Download get-pip.py
    print("Installing pip...")
    subprocess.run([sys.executable, "-m", "pip", "install", "pip"], check=True) # Use system pip to get the script or just download it
    
    # Actually, the easiest way is to use the system python to install to the target dir
    # But embeddable python is tricky.
    
    # Simple approach for the user:
    # Just install the requirements using the system python into the local folder?
    # No, that might mix architectures.
    
    # Better: Use the bundled python to install its own requirements
    # But first we need to enable site-packages in the .pth file
    pth_file = os.path.join(python_dir, "python311._pth")
    if os.path.exists(pth_file):
        with open(pth_file, "r") as f:
            lines = f.readlines()
        
        if "import site\n" not in lines:
            with open(pth_file, "a") as f:
                f.write("\nimport site\n")
            print("Enabled site-packages in bundled Python.")

    print("\nBundled environment is ready for dependency injection.")
    print("Please run: python -m pip install -r requirements.txt --target ./python/Lib/site-packages")

if __name__ == "__main__":
    prepare_bundled_python()
