#!/usr/bin/env python3
"""Compile the small read-only Android provider reader; no phone is contacted."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk',type=Path,default=Path.home()/'Android/Sdk')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    sdk=args.sdk
    with tempfile.TemporaryDirectory(prefix='chat-phone-build-') as tmp:
        root=Path(tmp);classes=root/'classes';dex=root/'dex';classes.mkdir();dex.mkdir()
        android=sdk/'platforms/android-36/android.jar'
        source=Path(__file__).resolve().parent/'chat_phone/ChatPhoneReader.java'
        subprocess.run(['javac','--release','8','-Xlint:-options','-classpath',str(android),'-d',str(classes),str(source)],check=True)
        subprocess.run([str(sdk/'build-tools/36.0.0/d8'),'--lib',str(android),'--min-api','31','--output',str(dex),str(classes/'ChatPhoneReader.class')],check=True)
        args.output.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with zipfile.ZipFile(args.output,'w') as jar:
            jar.writestr(zipfile.ZipInfo('classes.dex',date_time=(1980,1,1,0,0,0)),(dex/'classes.dex').read_bytes())
        args.output.chmod(0o600)
    print('Reader built; sha256='+hashlib.sha256(args.output.read_bytes()).hexdigest())


if __name__=='__main__':main()
