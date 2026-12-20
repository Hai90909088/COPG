#!/system/bin/sh

until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 2
done

sleep 5
MODDIR="/data/adb/modules/COPG"
if [ -f "$MODDIR/COPG.json" ]; then
    chmod 0644 "$MODDIR/COPG.json" 2>/dev/null
    chcon u:object_r:system_file:s0 "$MODDIR/COPG.json" 2>/dev/null
fi
if [ -x "$MODDIR/controller" ]; then
    exec "$MODDIR/controller" >/dev/null 2>&1 &
fi
