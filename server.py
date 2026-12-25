"""Сервер FRONT: аккаунты, друзья, комнаты и пересылка сообщений между игроками."""
import asyncio, base64, hashlib, hmac, json, os, secrets, struct, time, urllib.request

class ConnectionClosed(Exception):
    pass

class WS:
    """Минимальный WebSocket на стандартной библиотеке: ставить ничего не нужно."""
    def __init__(self, reader, writer):
        self.r, self.w = reader, writer

    async def send(self, text, op=1):
        data = text.encode() if isinstance(text, str) else text
        n = len(data)
        head = bytes([0x80 | op, n]) if n < 126 else bytes([0x80 | op, 126]) + struct.pack(">H", n) if n < 65536 else bytes([0x80 | op, 127]) + struct.pack(">Q", n)
        if self.w.is_closing() or self.w.transport.get_write_buffer_size() > 262144:
            raise ConnectionClosed  # игрок отвалился или не успевает
        self.w.write(head + data)

    async def recv(self):
        while True:
            a, b = await self.r.readexactly(2)
            n = b & 127
            if n == 126:
                n = struct.unpack(">H", await self.r.readexactly(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", await self.r.readexactly(8))[0]
            if n > 4096 or not b & 128 or not a & 128:
                raise ConnectionClosed
            mask = await self.r.readexactly(4)
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(await self.r.readexactly(n)))
            op = a & 15
            if op == 8:
                raise ConnectionClosed
            if op == 9:
                await self.send(data, 10)
            elif op == 1:
                return data.decode(errors="replace")

rooms = {}  # имя -> {место: (ws, ник, ID аккаунта)}
MAX = 8

async def send(ws, data):
    try:
        await ws.send(json.dumps(data, ensure_ascii=False))
    except ConnectionClosed:
        pass

# Хранилище аккаунтов: Upstash (если заданы переменные) или файл рядом с сервером
URL = os.environ.get("UPSTASH_REDIS_REST_URL")
TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN")
FILE = os.environ.get("DB_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "accounts.json"))
db = {"next": 1, "users": {}}  # ID (строкой) -> {token, nick, friends, salt, hash}
online = {}  # ID -> ws
fails = {}   # ID -> [ошибок подряд, заблокирован до]
lock = asyncio.Lock()
CREATOR = 1  # первый зарегистрированный аккаунт
banned = {}  # комната -> ID выгнанных

def is_admin(uid):
    return uid == CREATOR or bool(db["users"].get(str(uid), {}).get("admin"))

def upstash(*command):
    req = urllib.request.Request(URL, json.dumps(command).encode(), {"Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=10) as res:
        return json.load(res)["result"]

def load():
    # при ошибке сервер не стартует, чтобы не затереть аккаунты пустой базой
    if URL:
        raw = upstash("GET", "front")
    elif os.path.exists(FILE):
        with open(FILE, encoding="utf-8") as f:
            raw = f.read()
    else:
        raw = None
    if raw:
        db.update(json.loads(raw))

def write(raw):
    if URL:
        upstash("SET", "front", raw)
    else:
        with open(FILE + ".tmp", "w", encoding="utf-8") as f:
            f.write(raw)
        os.replace(FILE + ".tmp", FILE)

async def save():
    async with lock:
        try:
            await asyncio.to_thread(write, json.dumps(db, ensure_ascii=False))
        except (OSError, ValueError) as e:
            print("Не удалось сохранить аккаунты:", e, flush=True)

def hashed(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100000).hex()

def find(token):
    return next((int(i) for i, u in db["users"].items() if token and u["token"] == token), 0)

def room_of(uid):
    return next((n for n, r in rooms.items() if any(p[2] == uid for p in r.values())), "")

def number(value):
    try:
        return int(value)
    except (ValueError, TypeError, OverflowError):
        return 0

async def sign_in(ws, uid, old):
    if old and old != uid and online.get(old) is ws:
        del online[old]
    online[uid] = ws
    u = db["users"][str(uid)]
    await send(ws, {"t": "me", "id": uid, "token": u["token"], "nick": u["nick"], "password": "hash" in u,
                    "creator": uid == CREATOR, "admin": is_admin(uid)})

async def note(ws, text):
    await send(ws, {"t": "note", "text": text})

async def friends(ws, uid):
    out = []
    for f in db["users"][str(uid)]["friends"]:
        u = db["users"].get(str(f))
        if u:
            out.append({"id": f, "nick": u["nick"], "online": f in online, "room": room_of(f)})
    await send(ws, {"t": "friends", "list": out})

async def error(ws, text):
    await send(ws, {"t": "error", "text": text})

async def leave(ws, name, me):
    room = rooms.get(name)
    if not room or me not in room or room[me][0] is not ws:
        return
    del room[me]
    if me == 1:  # создатель вышел: комната закрывается
        del rooms[name]
        banned.pop(name, None)
        for other, *_ in room.values():
            await send(other, {"t": "closed"})
    else:
        for other, *_ in room.values():
            await send(other, {"t": "out", "id": me})

async def handle(ws):
    name, me, uid = None, 0, 0
    try:
        while True:
            raw = await ws.recv()
            try:
                m = json.loads(raw)
                kind = m["t"]
            except (ValueError, KeyError, TypeError):
                continue
            if kind == "auth":
                new = find(str(m.get("token", ""))) or uid
                if not new:  # новый аккаунт: следующий номер по порядку
                    new = db["next"]
                    db["next"] += 1
                    db["users"][str(new)] = {"token": secrets.token_hex(16), "nick": "ID %d" % new, "friends": []}
                    await save()
                elif db["users"][str(new)]["nick"] != "ID %d" % new:  # старые никнеймы заменяются на ID
                    db["users"][str(new)]["nick"] = "ID %d" % new
                    await save()
                await sign_in(ws, new, uid)
                uid = new
            elif kind == "login":
                target, password = number(m.get("id")), str(m.get("password", ""))[:64]
                u = db["users"].get(str(target))
                count, until = fails.get(target, (0, 0))
                if time.time() < until:
                    await error(ws, "Слишком много попыток, подождите минуту")
                elif not u or "hash" not in u or not hmac.compare_digest(u["hash"], await asyncio.to_thread(hashed, password, u["salt"])):
                    fails[target] = (0, time.time() + 60) if count >= 4 else (count + 1, 0)
                    await error(ws, "Неверный ID или пароль")
                else:
                    fails.pop(target, None)
                    await leave(ws, name, me)
                    name, me = None, 0
                    await sign_in(ws, target, uid)
                    uid = target
            elif not uid:
                await error(ws, "Обновите игру")
            elif kind == "password":
                password = str(m.get("password", ""))[:64]
                if len(password) < 6:
                    await error(ws, "Пароль должен быть не короче 6 символов"); continue
                u = db["users"][str(uid)]
                u["salt"] = secrets.token_hex(16)
                u["hash"] = await asyncio.to_thread(hashed, password, u["salt"])
                await save()
                await send(ws, {"t": "info", "text": "Аккаунт сохранён. Ваш ID %d, запомните его и пароль" % uid})
            elif kind == "grant":
                target = number(m.get("id"))
                u = db["users"].get(str(target))
                if uid != CREATOR:
                    await note(ws, "Админку выдаёт только создатель")
                elif not u or target == CREATOR:
                    await note(ws, "Игрок с таким ID не найден")
                else:
                    u["admin"] = bool(m.get("on"))
                    await save()
                    if target in online:
                        await sign_in(online[target], target, 0)
                    await note(ws, ("Админка выдана: ID %d" if u["admin"] else "Админка снята: ID %d") % target)
            elif kind == "kick":
                target = number(m.get("id"))
                room = rooms.get(name, {})
                if room.get(me, (None,))[0] is not ws or (me != 1 and uid != CREATOR) or target in (uid, CREATOR):
                    await note(ws, "Этого игрока выгнать нельзя")
                    continue
                for seat, (other, _, who) in list(room.items()):
                    if who == target:
                        banned.setdefault(name, set()).add(target)
                        await send(other, {"t": "kicked"})
                        await leave(other, name, seat)
            elif kind == "friends":
                await friends(ws, uid)
            elif kind in ("friend_add", "friend_del"):
                target = number(m.get("id"))
                mine = db["users"][str(uid)]["friends"]
                if kind == "friend_add":
                    if target == uid or str(target) not in db["users"]:
                        await error(ws, "Игрок с таким ID не найден"); continue
                    if target not in mine:
                        if len(mine) >= 50:
                            await error(ws, "Список друзей заполнен"); continue
                        mine.append(target)
                        await save()
                elif target in mine:
                    mine.remove(target)
                    await save()
                await friends(ws, uid)
            elif kind == "list":
                await send(ws, {"t": "rooms", "list": [{"name": n, "n": len(r), "max": MAX} for n, r in rooms.items()]})
            elif kind in ("create", "join"):
                await leave(ws, name, me)
                name, me = None, 0
                room_name = str(m.get("room", "")).strip()[:24]
                nick = db["users"][str(uid)]["nick"]
                if not room_name:
                    await send(ws, {"t": "error", "text": "Введите название комнаты"}); continue
                if kind == "create" and room_name in rooms:
                    await send(ws, {"t": "error", "text": "Такая комната уже есть"}); continue
                if kind == "join" and room_name not in rooms:
                    await send(ws, {"t": "error", "text": "Комната не найдена"}); continue
                if uid != CREATOR and uid in banned.get(room_name, ()):
                    await send(ws, {"t": "error", "text": "Вас выгнали из этой комнаты"}); continue
                room = rooms.setdefault(room_name, {})
                if len(room) >= MAX:
                    await send(ws, {"t": "error", "text": "Комната заполнена"}); continue
                i = 1
                while i in room:
                    i += 1
                name, me = room_name, i
                await send(ws, {"t": "joined", "id": me, "room": name, "players": {str(k): {"nick": v[1], "uid": v[2]} for k, v in room.items()}})
                for other, *_ in room.values():
                    await send(other, {"t": "in", "id": me, "nick": nick, "uid": uid})
                room[me] = (ws, nick, uid)
            elif kind == "msg" and rooms.get(name, {}).get(me, (None,))[0] is ws and isinstance(m.get("d"), dict):
                data = m["d"]
                if data.get("k") == "order" and (not is_admin(uid) or data.get("what") not in ("money", "heal")):
                    continue
                to = m.get("to", 0)
                for k, (other, *_) in list(rooms[name].items()):
                    if k != me and (not to or k == to):
                        await send(other, {"t": "msg", "from": me, "d": data})
    except (ConnectionClosed, ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    finally:
        if online.get(uid) is ws:
            del online[uid]
        await leave(ws, name, me)

async def client(reader, writer):
    try:
        request = (await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)).decode(errors="replace")
        headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in request.split("\r\n")[1:])}
        key = headers.get("sec-websocket-key")
        if not key:  # обычный заход из браузера и проверка хостинга
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nFRONT OK")
            return
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
        await handle(WS(reader, writer))
    except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()

async def main():
    load()
    server = await asyncio.start_server(client, "0.0.0.0", int(os.environ.get("PORT", 10000)))
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
