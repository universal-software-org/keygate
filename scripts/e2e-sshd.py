"""A throwaway SSH server on 127.0.0.1 for the end-to-end test: accepts one publickey login, then closes.

usage: python3 -I e2e-sshd.py HOST_KEY_FILE PUBLIC_KEY_BASE64 PORT_FILE
With @FILE for the key, it is read from that file at login, so it can be made after the port is known.
"""

import socket
import sys
import threading

import paramiko


class Server(paramiko.ServerInterface):
    def __init__(self, wanted):
        self.wanted = wanted

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        # Paramiko has checked the signature by the time this result counts.
        wanted = self.wanted
        if wanted.startswith("@"):
            with open(wanted[1:]) as file:
                wanted = file.read().split()[1]
        return paramiko.AUTH_SUCCESSFUL if key.get_base64() == wanted else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        channel.send(b"hello from the test server\n")
        channel.send_exit_status(0)
        threading.Timer(0.3, channel.close).start()
        return True


def main():
    host_key = paramiko.Ed25519Key.from_private_key_file(sys.argv[1])
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(60)
    with open(sys.argv[3], "w") as out:
        out.write(str(listener.getsockname()[1]))
    connection, _ = listener.accept()
    transport = paramiko.Transport(connection)
    transport.add_server_key(host_key)
    server = Server(sys.argv[2])
    transport.start_server(server=server)
    channel = transport.accept(30)
    print("authenticated" if transport.is_authenticated() else "not authenticated", flush=True)
    if channel:
        while not channel.closed:
            threading.Event().wait(0.1)
    transport.close()


main()
