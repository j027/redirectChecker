#!/bin/sh
set -e

Xvfb :0 -screen 0 1920x1080x24 -nolisten tcp &
XVFB_PID=$!

for _ in $(seq 1 30); do
  if [ -S /tmp/.X11-unix/X0 ]; then
    break
  fi
  sleep 0.5
done

fluxbox -display :0 &
FLUXBOX_PID=$!

# Dedicated private display for the Chrome unsafe-site reporter so concurrent
# hunter/classifier browsers on :0 can never steal X11 focus or dismiss menus.
Xvfb :99 -screen 0 1280x800x24 -nolisten tcp &
XVFB_REPORT_PID=$!

for _ in $(seq 1 30); do
  if [ -S /tmp/.X11-unix/X99 ]; then
    break
  fi
  sleep 0.5
done

fluxbox -display :99 &
FLUXBOX_REPORT_PID=$!

export CHROME_UNSAFE_SITE_DISPLAY=:99

# Session D-Bus + AT-SPI accessibility bus for driving Chrome's native Views
# menu by accessible name. Kept opt-in per browser (only the reporter sets
# ACCESSIBILITY_ENABLED=1) so hunter browsers incur zero accessibility overhead.
eval "$(dbus-launch --sh-syntax)"
export DBUS_SESSION_BUS_ADDRESS
if [ -x /usr/libexec/at-spi-bus-launcher ]; then
  DISPLAY=:99 /usr/libexec/at-spi-bus-launcher --launch-immediately &
  ATSPI_PID=$!
fi

x11vnc -display :0 -forever -shared -nopw -rfbport 5900 -quiet &
VNC_PID=$!

websockify --web=/usr/share/novnc 6080 localhost:5900 &
WS_PID=$!

cleanup_display() {
  kill ${WS_PID:-} ${VNC_PID:-} ${ATSPI_PID:-} ${DBUS_SESSION_BUS_PID:-} \
       ${FLUXBOX_REPORT_PID:-} ${XVFB_REPORT_PID:-} \
       ${FLUXBOX_PID:-} ${XVFB_PID:-} 2>/dev/null || true
  wait ${WS_PID:-} ${VNC_PID:-} ${ATSPI_PID:-} ${DBUS_SESSION_BUS_PID:-} \
       ${FLUXBOX_REPORT_PID:-} ${XVFB_REPORT_PID:-} \
       ${FLUXBOX_PID:-} ${XVFB_PID:-} 2>/dev/null || true
}

shutdown() {
  trap - TERM INT
  status=0
  if [ -n "${APP_PID:-}" ]; then
    kill -TERM "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || status=$?
  fi
  cleanup_display
  exit "$status"
}
trap shutdown TERM INT

"$@" &
APP_PID=$!

status=0
wait "$APP_PID" || status=$?
cleanup_display
exit "$status"
