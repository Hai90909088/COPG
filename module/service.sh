#!/system/bin/sh

until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 2
done

sleep 5
MODDIR="/data/adb/modules/COPG"

for f in "$MODDIR/COPG.json" "$MODDIR/list.json" "$MODDIR/global.json"; do
    if [ -f "$f" ]; then
        chmod 0644 "$f" 2>/dev/null
        chcon u:object_r:system_file:s0 "$f" 2>/dev/null
    fi
done

for f in "$MODDIR/zygisk/"*.so; do
    if [ -f "$f" ]; then
        chmod 0755 "$f" 2>/dev/null
        chcon u:object_r:system_lib_file:s0 "$f" 2>/dev/null
    fi
done

if [ -f "/data/system/copg_vpnn.txt" ]; then
    chmod 0644 "/data/system/copg_vpnn.txt" 2>/dev/null
    chcon u:object_r:system_data_file:s0 "/data/system/copg_vpnn.txt" 2>/dev/null
fi

# Reset system_server boot-crash guards after a successful boot
for g in copg_fs_bootguard copg_vpn_bootguard copg_lang_bootguard copg_wallpaper_bootguard copg_account_bootguard copg_ssaid_bootguard copg_playsrc_bootguard copg_tensorfeat_bootguard copg_corepatch_bootguard copg_hidedev_bootguard; do
    if [ -f "/data/system/$g" ]; then
        echo 0 > "/data/system/$g" 2>/dev/null
        chmod 0644 "/data/system/$g" 2>/dev/null
    fi
done

# Self-heal suffixed binaries if a partial install skipped customize.sh rename
for b in copg_lic controller; do
    [ -e "$MODDIR/$b" ] && continue
    for s in "$MODDIR/${b}_arm64" "$MODDIR/${b}_armv7" "$MODDIR/${b}_x86_64"; do
        if [ -e "$s" ]; then
            mv "$s" "$MODDIR/$b" 2>/dev/null && chmod 0755 "$MODDIR/$b" 2>/dev/null
            break
        fi
    done
done

if [ -x "$MODDIR/proxy/copg_proxy.sh" ]; then
    nohup sh "$MODDIR/proxy/copg_proxy.sh" watch >/dev/null 2>&1 &
fi

if [ -x "$MODDIR/copg_lic" ]; then
    ( while true; do "$MODDIR/copg_lic" tick >/dev/null 2>&1; sleep 21600; done ) &
fi

if [ -x "$MODDIR/controller" ]; then
    exec "$MODDIR/controller" >/dev/null 2>&1 &
fi
