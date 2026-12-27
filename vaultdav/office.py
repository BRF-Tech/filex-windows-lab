# LibreOffice, with its window, on documents that are on the mounted vault: open,
# change, save five times, close, open again. Run with LibreOffice's own Python.
#
#   python office.py <drive, like Y:> <the mount's address, or the served folder> <labtool> <needles> <scan dir>...
import datetime, hashlib, io, os, shutil, subprocess, sys, time, urllib.error, urllib.parse, urllib.request, zipfile

import uno
from com.sun.star.beans import PropertyValue

drive, addr, labtool, needles = sys.argv[1:5]
scan_dirs = sys.argv[5:]
STEM = os.environ.get("LAB_STEM", "libre")
HTTP = addr.startswith("http")  # else the folder the server serves
work = os.environ.get("LAB_WORK", r"C:\lab\work")
tag = os.environ["LAB_TAG"]
FILTERS = {"docx": "MS Word 2007 XML", "xlsx": "Calc MS Excel 2007 XML", "pptx": "Impress MS PowerPoint 2007 XML"}
FACTORY = {"docx": "swriter", "xlsx": "scalc", "pptx": "simpress"}


def say(*a):
    print(datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3], *a, flush=True)


def mark(name):
    if not HTTP:
        with open(os.path.join(work, "marks.txt"), "a") as f:
            f.write(datetime.datetime.now().strftime("%H:%M:%S.%f") + " " + name + chr(10))
        return
    urllib.request.urlopen("http://127.0.0.1:18091/__mark?name=" + urllib.parse.quote(name)).read()


def prop(**kw):
    return tuple(PropertyValue(Name=k, Value=v) for k, v in kw.items())


def held(name):
    if not HTTP:
        try:
            with open(os.path.join(addr, name), "rb") as f:
                return f.read()
        except OSError as e:
            return str(e).encode()
    try:
        with urllib.request.urlopen(addr + urllib.parse.quote(name)) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        return b"status %d" % e.code


def whole(b, sentence):
    try:
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            if z.testzip():
                return False
            return any(sentence.encode() in z.read(n) for n in z.namelist())
    except zipfile.BadZipFile:
        return False


def scan(label):
    r = subprocess.run([labtool, "scan", "-label", label, "-needles", needles] + scan_dirs, capture_output=True, text=True)
    say("SCAN", r.stdout.strip(), r.stderr.strip())


def connect():
    ctx = uno.getComponentContext()
    res = ctx.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver", ctx)
    for _ in range(120):
        try:
            c = res.resolve("uno:socket,host=127.0.0.1,port=2002;urp;StarOffice.ComponentContext")
            return c, c.ServiceManager.createInstanceWithContext("com.sun.star.frame.Desktop", c)
        except Exception:
            time.sleep(1)
    raise SystemExit("LibreOffice did not answer within 120 s")


def write(doc, kind, k, sentence):
    if kind == "docx":
        doc.Text.setString(sentence)
    elif kind == "xlsx":
        doc.Sheets.getByIndex(0).getCellByPosition(0, k).setString(sentence)
    else:
        page = doc.DrawPages.getByIndex(0)
        if k == 0:
            shape = doc.createInstance("com.sun.star.drawing.TextShape")
            shape.setPosition(uno.createUnoStruct("com.sun.star.awt.Point", 1000, 1000))
            shape.setSize(uno.createUnoStruct("com.sun.star.awt.Size", 15000, 3000))
            page.add(shape)
        page.getByIndex(page.Count - 1).setString(sentence)


def last(doc, kind):
    if kind == "docx":
        return doc.Text.getString()
    if kind == "xlsx":
        return doc.Sheets.getByIndex(0).getCellByPosition(0, 5).getString()
    page = doc.DrawPages.getByIndex(0)
    return page.getByIndex(page.Count - 1).getString()


def url(path):
    return uno.systemPathToFileUrl(path)


def put(name, path):
    if not HTTP:
        shutil.copyfile(path, os.path.join(addr, name))
        t = time.time()
        while time.time() - t < 90 and not os.path.exists(drive + "\\" + name):
            time.sleep(0.2)
        say(name, "put into the folder, there on the drive after %.1f s" % (time.time() - t))
        return
    with open(path, "rb") as f:
        urllib.request.urlopen(urllib.request.Request(addr + name, data=f.read(), method="PUT")).read()


ctx, desktop = connect()
say("connected")
# Autosave every minute, so that its copy is made while we look.
conf = ctx.ServiceManager.createInstanceWithContext("com.sun.star.configuration.ConfigurationProvider", ctx)
try:
    a = conf.createInstanceWithArguments("com.sun.star.configuration.ConfigurationUpdateAccess", prop(nodepath="/org.openoffice.Office.Recovery/AutoSave"))
    say("autosave as installed:", a.getPropertyValue("Enabled"), a.getPropertyValue("TimeIntervall"), "min")
    a.setPropertyValue("Enabled", True)
    a.setPropertyValue("TimeIntervall", 1)
    a.commitChanges()
except Exception as e:
    say("autosave not set:", e)

for kind in ("docx", "xlsx", "pptx"):
    name = STEM + ".%s" % kind
    local = os.path.join(work, name)
    d = desktop.loadComponentFromURL("private:factory/" + FACTORY[kind], "_blank", 0, ())
    write(d, kind, 0, "as it was " + tag)
    d.storeAsURL(url(local), prop(FilterName=FILTERS[kind]))
    d.close(True)
    put(name, local)

    mark("%s: open" % name)
    t = time.time()
    d = desktop.loadComponentFromURL(url(drive + "\\" + name), "_blank", 0, ())
    if d is None:
        say(name, "DID NOT OPEN")
        continue
    say(name, "opened in %.1f s, read-only: %s" % (time.time() - t, d.isReadonly()))
    time.sleep(3)
    good = 0
    for k in range(1, 6):
        sentence = "%s save %d of %s" % (kind, k, tag)
        write(d, kind, k, sentence)
        mark("%s: save %d" % (name, k))
        t = time.time()
        try:
            d.store()
        except Exception as e:
            say(name, "save", k, "REFUSED:", type(e).__name__, getattr(e, "Message", e))
            continue
        ms = (time.time() - t) * 1000
        ok = False
        for _ in range(60):
            b = held(name)
            ok = whole(b, sentence)
            if ok:
                break
            time.sleep(0.25)
        good += ok
        say(name, "save", k, "%.0f ms," % ms, "whole in the mount" if ok else "NOT whole in the mount (%d bytes)" % len(b), hashlib.sha256(b).hexdigest()[:12])
        time.sleep(2)
    if kind == "docx":
        scan(STEM + ".docx open and saved")
        d.Text.setString("not saved yet " + tag)
        time.sleep(100)
        scan(STEM + ".docx changed, not saved, autosave has run")
        d.store()
    # The document changed elsewhere while it is open here for writing.
    code = 999
    if HTTP:
        r = urllib.request.Request(addr + name, data=b"x", method="PUT")
        try:
            code = urllib.request.urlopen(r).status
        except urllib.error.HTTPError as e:
            code = e.code
        say(name, "written by somebody else while it is open: status", code)
    mark("%s: close" % name)
    d.close(True)
    time.sleep(4)
    if code >= 400:
        mark("%s: open again" % name)
        d = desktop.loadComponentFromURL(url(drive + "\\" + name), "_blank", 0, prop(Hidden=True))
        if d is None:
            say(name, "DID NOT OPEN AGAIN")
        else:
            say(name, "opened again, holds:", repr(last(d, kind)))
            d.close(True)
    say("RESULT", name, "%d of 5 saves whole" % good)
    time.sleep(3)

# A presentation of more than 60 MB (a picture that does not compress).
if not HTTP:
    name = STEM + "-large.pptx"
    local = os.path.join(work, name)
    shutil.copyfile(os.path.join(work, STEM + ".pptx"), local)
    with zipfile.ZipFile(local, "a", zipfile.ZIP_STORED) as z:
        z.writestr("ppt/media/padding.bin", os.urandom(66000000))
    put(name, local)
    t = time.time()
    d = desktop.loadComponentFromURL(url(drive + "\\" + name), "_blank", 0, prop(Hidden=True))
    say(name, "%d bytes, opened in %.1f s" % (os.path.getsize(local), time.time() - t))
    d.close(True)

# Changed elsewhere, then opened again.
name = STEM + "-fresh.docx"
for k in (1, 2):
    d = desktop.loadComponentFromURL("private:factory/swriter", "_blank", 0, prop(Hidden=True))
    d.Text.setString("version %d %s" % (k, tag))
    d.storeAsURL(url(os.path.join(work, "v%d.docx" % k)), prop(FilterName=FILTERS["docx"]))
    d.close(True)


def opened():
    d = desktop.loadComponentFromURL(url(drive + "\\" + name), "_blank", 0, prop(Hidden=True))
    s = d.Text.getString()
    d.close(True)
    return s


mark("fresh")
put(name, os.path.join(work, "v1.docx"))
say("fresh: first", repr(opened()))
time.sleep(3)
put(name, os.path.join(work, "v2.docx"))
t = time.time()
while time.time() - t < 150:
    s = opened()
    say("fresh: %.1f s after the change elsewhere: %r" % (time.time() - t, s))
    if s.startswith("version 2"):
        break
    time.sleep(2)

scan("every document closed, LibreOffice still running")
# A document changed and not saved when the program is ended by force.
d = desktop.loadComponentFromURL(url(drive + "\\" + STEM + ".docx"), "_blank", 0, ())
d.Text.setString("not saved yet, before the crash " + tag)
time.sleep(90)
say("leaving a changed document open")
