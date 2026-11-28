import plistlib,sys
from pathlib import Path
p=Path(sys.argv[1])/'Contents'/'Info.plist'
x=plistlib.loads(p.read_bytes()); x.update(CFBundleIdentifier='com.freevpn.desktop',CFBundleShortVersionString='1.0',CFBundleVersion='1.0',CFBundleName='FreeVPN',CFBundleDisplayName='FreeVPN',NSHumanReadableCopyright='Copyright Wiktor Laskowski'); p.write_bytes(plistlib.dumps(x))
