"""Physical IEEE 802.11n Levis + CoAP + MQTT IoT sensor node for Pycom LoPy4 + Pysense.

Serves live SI7006A20 temperature/humidity telemetry over a real 802.11n link:
  - Levis UDP Multicast/Broadcast Discovery (:5683)
  - Levis UDP 3-way FlowState (:5684)
  - CoAP RFC 7252 CON UDP (:5685)
  - MQTT 3.1.1 QoS 1 via broker (:1883, topics levis/req/temp -> levis/resp/temp)

Uses event-driven uselect.select() to eliminate polling jitter and reports live
ESP32 MicroPython SRAM (gc.mem_free) and Wi-Fi RSSI.
"""

import gc
import time
import uselect as select
import usocket as socket
import ustruct as struct
from machine import I2C
from network import WLAN

from levis_mpy import (
    MSG_ACK,
    MSG_DISCOVERY,
    MSG_DISCOVERY_RESP,
    MSG_REQUEST,
    MSG_RESPONSE,
    blake2b224,
    decode_levis,
    encode_levis,
    read_pysense_si7006,
)

TOPIC_NAME = "ndn/local/sensor/temperature"
TOPIC_HASH = blake2b224(TOPIC_NAME)
MQTT_REQ_TOPIC = b"levis/req/temp"
MQTT_RESP_TOPIC = b"levis/resp/temp"


def _mqtt_encode_rem_len(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def _mqtt_str(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def _mqtt_connect_pkt(client_id=b"lopy4-sensor", keepalive=60):
    vh = _mqtt_str(b"MQTT") + bytes([4, 2]) + struct.pack(">H", keepalive)
    pl = _mqtt_str(client_id)
    return b"\x10" + _mqtt_encode_rem_len(len(vh) + len(pl)) + vh + pl


def _mqtt_subscribe_pkt(pid, topic, qos=1):
    vh = struct.pack(">H", pid)
    pl = _mqtt_str(topic) + bytes([qos])
    return b"\x82" + _mqtt_encode_rem_len(len(vh) + len(pl)) + vh + pl


def _mqtt_publish_qos1_pkt(topic, payload, pid):
    vh = _mqtt_str(topic) + struct.pack(">H", pid)
    return b"\x32" + _mqtt_encode_rem_len(len(vh) + len(payload)) + vh + payload


def _mqtt_puback_pkt(pid):
    return b"\x40\x02" + struct.pack(">H", pid)


def _mqtt_recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("MQTT socket closed")
        buf.extend(chunk)
    return bytes(buf)


def _mqtt_connect_broker(broker_ip, broker_port=1883):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass
    s.settimeout(5.0)
    s.connect((broker_ip, broker_port))
    s.sendall(_mqtt_connect_pkt())
    connack = _mqtt_recv_exact(s, 4)
    if len(connack) != 4 or connack[0] != 0x20 or connack[3] != 0:
        s.close()
        raise OSError("MQTT CONNACK error")
    s.sendall(_mqtt_subscribe_pkt(1, MQTT_REQ_TOPIC, qos=1))
    suback = _mqtt_recv_exact(s, 5)
    if len(suback) != 5 or suback[0] != 0x90:
        s.close()
        raise OSError("MQTT SUBACK error")
    s.setblocking(False)
    return s


def _mqtt_drain_frames(rxbuf, sock, cached_t, cached_h, next_pid):
    """Parse all complete MQTT frames from rxbuf; reply to QoS-1 PUBLISH frames."""
    while len(rxbuf) >= 2:
        ptype = rxbuf[0] >> 4
        flags = rxbuf[0] & 0x0F
        # Decode variable-length remaining length
        mult = 1
        rem_len = 0
        idx = 1
        complete_len = False
        while idx < len(rxbuf):
            b = rxbuf[idx]
            rem_len += (b & 0x7F) * mult
            idx += 1
            if (b & 0x80) == 0:
                complete_len = True
                break
            mult *= 128
            if mult > 128 * 128 * 128:
                return bytearray(), next_pid
        if not complete_len or len(rxbuf) < idx + rem_len:
            break
        body = bytes(rxbuf[idx : idx + rem_len])
        rxbuf = rxbuf[idx + rem_len :]

        if ptype == 3:  # PUBLISH
            qos = (flags >> 1) & 0x03
            tlen = (body[0] << 8) | body[1]
            pos = 2 + tlen
            pid = 0
            if qos > 0:
                pid = (body[pos] << 8) | body[pos + 1]
                pos += 2
                sock.sendall(_mqtt_puback_pkt(pid))
            req_pl = body[pos:]
            # Format: b"<seq>|<pad>" -> reply b"<seq>|<temp>C;<hum>%|<pad>"
            sep = req_pl.find(b"|")
            seq_prefix = req_pl[:sep] if sep != -1 else req_pl[:16]
            val = ("%.2fC;%.1f%%" % (cached_t, cached_h)).encode("utf-8")
            base = seq_prefix + b"|" + val
            if len(req_pl) > len(base) + 1:
                resp_pl = base + b"|" + (b"x" * (len(req_pl) - len(base) - 1))
            else:
                resp_pl = base
            next_pid = (next_pid % 65534) + 1
            sock.sendall(_mqtt_publish_qos1_pkt(MQTT_RESP_TOPIC, resp_pl, next_pid))
        elif ptype == 4:  # PUBACK
            pass
        elif ptype == 13:  # PINGRESP
            pass
    return rxbuf, next_pid


def connect_wifi(ssid, password, timeout_s=20):
    wlan = WLAN(mode=WLAN.STA)
    wlan.connect(ssid=ssid, auth=(WLAN.WPA2, password), timeout=timeout_s * 1000)
    t0 = time.ticks_ms()
    while not wlan.isconnected():
        if time.ticks_diff(time.ticks_ms(), t0) > timeout_s * 1000:
            raise OSError("Wi-Fi connection timeout")
        time.sleep_ms(200)
    ip = wlan.ifconfig()[0]
    rssi = wlan.joined_ap_info().rssi
    print("WIFI_OK ip=%s rssi=%ddBm mem_free=%d" % (ip, rssi, gc.mem_free()))
    return wlan, ip, rssi


def run_udp_node(ssid, password, broker_ip="10.99.0.1", sensor_refresh_ms=30000):
    wlan, ip, rssi = connect_wifi(ssid, password)
    disc_body = ('{"endpoint":"%s:5684","services":["%s"]}' % (ip, TOPIC_NAME)).encode("utf-8")
    i2c = I2C(0, I2C.MASTER, pins=("P22", "P21"))
    cached_t, cached_h = read_pysense_si7006(i2c)
    last_read = time.ticks_ms()

    # Bind Levis Discovery (:5683), Levis UDP (:5684), CoAP UDP (:5685)
    s_disc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s_disc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s_disc.bind(("0.0.0.0", 5683))
    s_disc.setblocking(False)

    s_levis = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s_levis.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s_levis.bind(("0.0.0.0", 5684))
    s_levis.setblocking(False)

    s_coap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s_coap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s_coap.bind(("0.0.0.0", 5685))
    s_coap.setblocking(False)

    s_mqtt = None
    mqtt_rx = bytearray()
    mqtt_pid = 10
    last_ping = time.ticks_ms()
    if broker_ip:
        try:
            s_mqtt = _mqtt_connect_broker(broker_ip, 1883)
            print("MQTT_OK broker=%s:1883" % broker_ip)
        except Exception as exc:
            print("MQTT_WARN err=%r" % (exc,))
            s_mqtt = None

    gc.collect()
    print(
        "NODE_READY ip=%s rssi=%d temp=%.2fC hum=%.2f%% mem_free=%d mqtt=%s"
        % (ip, rssi, cached_t, cached_h, gc.mem_free(), s_mqtt is not None)
    )

    while True:
        now = time.ticks_ms()
        if time.ticks_diff(now, last_read) >= sensor_refresh_ms:
            try:
                cached_t, cached_h = read_pysense_si7006(i2c)
            except Exception:
                pass
            last_read = now

        if s_mqtt is not None and time.ticks_diff(now, last_ping) >= 20000:
            try:
                s_mqtt.sendall(b"\xc0\x00")
            except Exception:
                try:
                    s_mqtt.close()
                except Exception:
                    pass
                s_mqtt = None
            last_ping = now

        rlist = [s_disc, s_levis, s_coap]
        if s_mqtt is not None:
            rlist.append(s_mqtt)

        try:
            readable, _, _ = select.select(rlist, [], [], 0.05)
        except Exception:
            readable = rlist

        for sock in readable:
            if sock is s_disc:
                try:
                    data, addr = s_disc.recvfrom(1500)
                    h, mtype, seq, _slen, _pl = decode_levis(data, parse_json=False)
                    if mtype == MSG_DISCOVERY and h == TOPIC_HASH:
                        resp = encode_levis(TOPIC_HASH, MSG_DISCOVERY_RESP, seq, disc_body)
                        s_disc.sendto(resp, addr)
                except Exception:
                    pass

            elif sock is s_levis:
                try:
                    data, addr = s_levis.recvfrom(1500)
                    h, mtype, seq, _slen, req_pl = decode_levis(data, parse_json=False)
                    if mtype == MSG_REQUEST and h == TOPIC_HASH:
                        sep = req_pl.find(b"|")
                        seq_prefix = req_pl[:sep] if sep != -1 else req_pl[:16]
                        val = ("%.2fC;%.1f%%" % (cached_t, cached_h)).encode("utf-8")
                        base = seq_prefix + b"|" + val
                        if len(req_pl) > len(base) + 1:
                            resp_pl = base + b"|" + (b"x" * (len(req_pl) - len(base) - 1))
                        else:
                            resp_pl = base
                        resp = encode_levis(TOPIC_HASH, MSG_RESPONSE, seq, resp_pl)
                        s_levis.sendto(resp, addr)
                    elif mtype == MSG_ACK:
                        pass
                except Exception:
                    pass

            elif sock is s_coap:
                try:
                    data, addr = s_coap.recvfrom(1500)
                    if len(data) >= 4:
                        tkl = data[0] & 0x0F
                        mid = data[2:4]
                        token = data[4 : 4 + tkl]
                        idx = data.find(b"\xFF", 4 + tkl)
                        req_pl = data[idx + 1 :] if idx != -1 else b""
                        sep = req_pl.find(b"|")
                        seq_prefix = req_pl[:sep] if sep != -1 else req_pl[:16]
                        val = ("%.2fC;%.1f%%" % (cached_t, cached_h)).encode("utf-8")
                        base = seq_prefix + b"|" + val
                        if len(req_pl) > len(base) + 1:
                            body = base + b"|" + (b"x" * (len(req_pl) - len(base) - 1))
                        else:
                            body = base
                        hdr = (
                            bytes([(1 << 6) | (2 << 4) | tkl, (2 << 5) | 5])
                            + mid
                            + token
                            + b"\xFF"
                        )
                        s_coap.sendto(hdr + body, addr)
                except Exception:
                    pass

            elif sock is s_mqtt:
                try:
                    chunk = s_mqtt.recv(1500)
                    if not chunk:
                        s_mqtt.close()
                        s_mqtt = None
                        mqtt_rx = bytearray()
                    else:
                        mqtt_rx.extend(chunk)
                        mqtt_rx, mqtt_pid = _mqtt_drain_frames(
                            mqtt_rx, s_mqtt, cached_t, cached_h, mqtt_pid
                        )
                except OSError:
                    pass
                except Exception:
                    pass
