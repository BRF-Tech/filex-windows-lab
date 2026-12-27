# A laboratory SMB 2 server on 127.0.0.1: smbsrv.py <port> password|guest <folder>
import logging, os, sys

from impacket import smbserver
from impacket.ntlm import compute_lmhash, compute_nthash

logging.basicConfig(level=logging.INFO, stream=sys.stdout)
port, how, folder = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = smbserver.SimpleSMBServer(listenAddress="127.0.0.1", listenPort=port)
s.setSMB2Support(True)
s.addShare("SHARE", folder)
if how == "password":
    pw = os.environ["LAB_SMB_PW"]
    s.addCredential("lab", 0, compute_lmhash(pw), compute_nthash(pw))
s.setLogFile("")
s.start()
