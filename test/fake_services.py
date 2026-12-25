#!/usr/bin/env python3
"""Board services the cloud client calls, for test/integration.sh:
Iot1.Command (device "locked" is refused as the guard would at L3),
Settings1.Preferences.Set, Power1.Restart, Guard1.GetLevel (L0) and
Vehicle1.Get(ignition) = 0. Calls are printed for the test to grep."""
import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
names = [dbus.service.BusName(n, bus) for n in (
    "vn.sparc.esca.Iot1", "vn.sparc.esca.Settings1", "vn.sparc.esca.Power1",
    "vn.sparc.esca.Guard1", "vn.sparc.esca.Vehicle1")]


class Denied(dbus.DBusException):
    _dbus_error_name = "vn.sparc.esca.Error.Denied"


def log(*a):
    print(*a, flush=True)


class Iot(dbus.service.Object):
    @dbus.service.method("vn.sparc.esca.Iot1", in_signature="ssa{sv}")
    def Command(self, device, command, args):
        if device == "locked":
            raise Denied("protection level L3")
        log("iot", device, command, ",".join(f"{k}={args[k]}" for k in sorted(args)))


class Settings(dbus.service.Object):
    @dbus.service.method("vn.sparc.esca.Settings1.Preferences", in_signature="ss")
    def Set(self, key, value):
        log("pref", key, value)


class Power(dbus.service.Object):
    @dbus.service.method("vn.sparc.esca.Power1", in_signature="s")
    def Restart(self, reason):
        log("restart", reason)


class Guard(dbus.service.Object):
    @dbus.service.method("vn.sparc.esca.Guard1", out_signature="uas")
    def GetLevel(self):
        return dbus.UInt32(0), dbus.Array([], signature="s")


class Vehicle(dbus.service.Object):
    @dbus.service.method("vn.sparc.esca.Vehicle1", in_signature="s", out_signature="vtb")
    def Get(self, name):
        return dbus.Double(0), dbus.UInt64(0), False


Iot(bus, "/vn/sparc/esca/Iot1")
Settings(bus, "/vn/sparc/esca/Settings1")
Power(bus, "/vn/sparc/esca/Power1")
Guard(bus, "/vn/sparc/esca/Guard1")
Vehicle(bus, "/vn/sparc/esca/Vehicle1")
log("ready")
GLib.MainLoop().run()
