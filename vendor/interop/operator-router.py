"""Loopback SSH router fixture for operator-pilot.mjs. No laboratory or OS credentials."""
import base64
import hashlib
import json
import secrets
import socket
import sys
import threading
import paramiko

key = paramiko.RSAKey.generate(2048)
password = secrets.token_urlsafe(24)
key_hash = 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')


class Shell(paramiko.ServerInterface):
    def __init__(self):
        self.ready = threading.Event()

    def check_auth_password(self, user, value):
        return paramiko.AUTH_SUCCESSFUL if user == 'pilot' and secrets.compare_digest(value, password) else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True


def endpoint(name, fault):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(4)
    state = {'changed': False, 'writes': 0}

    def serve():
        while True:
            sock, _ = listener.accept()
            t = paramiko.Transport(sock)
            try:
                t.add_server_key(key)
                server = Shell()
                t.start_server(server=server)
                ch = t.accept(10)
                if ch is None or not server.ready.wait(10):
                    continue
                ch.sendall((name + '#').encode())
                pending = b''
                while True:
                    data = ch.recv(2048)
                    if not data:
                        break
                    pending += data
                    while b'\r' in pending:
                        line, pending = pending.split(b'\r', 1)
                        command = line.decode('ascii')
                        result = ''
                        if command == 'show ip bgp summary':
                            result = 'Idle' if fault == 'health' and state['changed'] else 'Established'
                        elif command == 'show configuration changes':
                            result = 'applied changes: ' + str(state['writes'])
                        elif command == 'description TEST-CHANGE':
                            state['changed'] = True
                            state['writes'] += 1
                            if fault == 'disconnect':
                                t.close()
                                break
                        else:
                            result = '% Invalid input'
                        ch.sendall((command + '\r\n' + result + '\r\n' + name + '#').encode())
            except (EOFError, OSError, paramiko.SSHException):
                pass
            finally:
                t.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


print(json.dumps({'password': password, 'key': key_hash, 'version': paramiko.__version__,
                  'active': endpoint('active', None), 'standby': endpoint('standby', 'health'),
                  'interrupted': endpoint('interrupted', 'disconnect')}), flush=True)
sys.stdin.buffer.read()
