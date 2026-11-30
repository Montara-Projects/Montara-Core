"""Windows fixture primitives; not a general filesystem sandbox.

Private root owned by current principal; no other allow ACE except SYSTEM.
Hold non-reparse directory handles (no FILE_SHARE_DELETE) across operations.
Trusted ancestors and same principal are not an adversarial security boundary.
"""
import os
from pathlib import Path
import stat
from contextlib import contextmanager

if os.name == "nt":
    import msvcrt
    import pywintypes
    import win32api
    import win32con
    import win32file
    import win32security

REPARSE = 0x400


def current_sid():
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        return win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        token.Close()


def sid_text(sid):
    return win32security.ConvertSidToStringSid(sid)


def no_reparse(path):
    path = Path(path)
    if not path.is_absolute():
        raise OSError("absolute local path required")
    for p in (*reversed(path.parents), path):
        info = p.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info,"st_file_attributes",0) & REPARSE:
            raise OSError("reparse path denied")
    return path


def verify_private(path):
    """Read actual owner/DACL, not chmod emulation or an icacls exit code."""
    path = no_reparse(path)
    desc = win32security.GetNamedSecurityInfo(str(path),win32security.SE_FILE_OBJECT,
             win32security.OWNER_SECURITY_INFORMATION|win32security.DACL_SECURITY_INFORMATION)
    owner = sid_text(desc.GetSecurityDescriptorOwner())
    user = sid_text(current_sid())
    if owner != user:
        raise OSError("private root owner mismatch")
    acl = desc.GetSecurityDescriptorDacl()
    if acl is None:
        raise OSError("null DACL")
    own = False
    for i in range(acl.GetAceCount()):
        header, mask, sid = acl.GetAce(i)
        if header[0] != win32security.ACCESS_ALLOWED_ACE_TYPE:
            raise OSError("unexpected private ACL entry")
        principal = sid_text(sid)
        if principal not in {user,"S-1-5-18"}:
            raise OSError("private ACL permits another principal")
        if principal == user and not (header[1] & 8) and mask & 0x1F01FF == 0x1F01FF:
            own = True
    if not own:
        raise OSError("private ACL does not grant owner access")
    return path


def security_attributes(*, directory):
    acl=win32security.ACL()
    flags=(win32con.OBJECT_INHERIT_ACE|win32con.CONTAINER_INHERIT_ACE) if directory else 0
    for sid in (current_sid(),win32security.ConvertStringSidToSid("S-1-5-18")):
        acl.AddAccessAllowedAceEx(win32security.ACL_REVISION,flags,0x1F01FF,sid)
    descriptor=win32security.SECURITY_DESCRIPTOR()
    descriptor.SetSecurityDescriptorOwner(current_sid(),False)
    descriptor.SetSecurityDescriptorDacl(True,acl,False)
    descriptor.SetSecurityDescriptorControl(win32security.SE_DACL_PROTECTED,
                                            win32security.SE_DACL_PROTECTED)
    attrs=pywintypes.SECURITY_ATTRIBUTES()
    attrs.SECURITY_DESCRIPTOR=descriptor
    return attrs


def make_private(path):
    """Only for an exclusive new fixture directory under trusted runner root."""
    path = Path(path)
    no_reparse(path.parent)
    try:
        win32file.CreateDirectory(str(path),security_attributes(directory=True))
    except pywintypes.error as exc:
        if exc.winerror in (80,183):
            raise FileExistsError("local entry exists") from None
        raise OSError("private directory creation rejected") from None
    return verify_private(path)


def _open(path, access, share, disposition, flags, security=None):
    try:
        handle = win32file.CreateFile(str(path),access,share,security,disposition,
                                      flags|0x00200000,None)
    except pywintypes.error as exc:
        if exc.winerror in (2,3):
            raise FileNotFoundError("local entry missing") from None
        if exc.winerror in (80,183):
            raise FileExistsError("local entry exists") from None
        raise OSError("native open rejected") from None
    info = win32file.GetFileInformationByHandle(handle)
    if info[0] & REPARSE:
        handle.Close()
        raise OSError("reparse handle denied")
    return handle,info


class Directory:
    def __init__(self,path):
        self.path=verify_private(path)
        self.handle,self.info=_open(self.path,0x80,
            win32con.FILE_SHARE_READ|win32con.FILE_SHARE_WRITE,
            win32con.OPEN_EXISTING,0x02000000)
        if not self.info[0]&win32con.FILE_ATTRIBUTE_DIRECTORY:
            self.handle.Close()
            raise OSError("not directory")

    def close(self):
        self.handle.Close()

    def check(self):
        verify_private(self.path)
        h,info=_open(self.path,0x80,
            win32con.FILE_SHARE_READ|win32con.FILE_SHARE_WRITE,
            win32con.OPEN_EXISTING,0x02000000)
        try:
            if (info[4],info[8],info[9])!=(self.info[4],self.info[8],self.info[9]):
                raise OSError("directory identity changed")
        finally:
            h.Close()


def identity(directory):
    info=directory.info
    return (info[4], (info[8]<<32)|info[9])


@contextmanager
def open_file(directory,filename,*,write=False):
    directory.check()
    path=directory.path/filename
    if not write:
        verify_private(path)
    handle,info=_open(path,win32con.GENERIC_WRITE if write else win32con.GENERIC_READ,
        win32con.FILE_SHARE_READ if write else win32con.FILE_SHARE_READ|win32con.FILE_SHARE_DELETE,
        win32con.CREATE_NEW if write else win32con.OPEN_EXISTING,win32con.FILE_ATTRIBUTE_NORMAL,
        security_attributes(directory=False) if write else None)
    if info[0]&win32con.FILE_ATTRIBUTE_DIRECTORY:
        handle.Close()
        raise OSError("not regular file")
    try:
        fd=msvcrt.open_osfhandle(handle.Detach(),os.O_BINARY|(os.O_WRONLY if write else os.O_RDONLY))
    except BaseException:
        handle.Close()
        raise
    with os.fdopen(fd,"wb" if write else "rb") as stream:
        verify_private(path)
        yield stream
    directory.check()


def mkdir(directory,filename):
    directory.check()
    make_private(directory.path/filename)


def link(src,source,dst,target):
    src.check()
    dst.check()
    verify_private(src.path/source)
    os.link(src.path/source,dst.path/target)
    dst.check()
    verify_private(dst.path/target)


def unlink(directory,filename):
    directory.check()
    verify_private(directory.path/filename)
    (directory.path/filename).unlink()
    directory.check()

def file_identity(stream):
    info=win32file.GetFileInformationByHandle(msvcrt.get_osfhandle(stream.fileno()))
    return (info[4], (info[8]<<32)|info[9])


def own_new(path):
    """Normalize only a freshly generated fixture entry under a verified private parent.

    Python's 0700 mkdir on Windows can set an explicit administrator ACE.
    Never admit that ACE or normalize arbitrary selected originals.
    """
    path=no_reparse(path)
    verify_private(path.parent)
    info=path.lstat()
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise OSError("unexpected generated fixture entry")
    acl=win32security.ACL()
    flags=(win32con.OBJECT_INHERIT_ACE|win32con.CONTAINER_INHERIT_ACE) if stat.S_ISDIR(info.st_mode) else 0
    for sid in (current_sid(),win32security.ConvertStringSidToSid("S-1-5-18")):
        acl.AddAccessAllowedAceEx(win32security.ACL_REVISION,flags,0x1F01FF,sid)
    win32security.SetNamedSecurityInfo(str(path),win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION|win32security.DACL_SECURITY_INFORMATION|win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        current_sid(),None,acl,None)
    return verify_private(path)
