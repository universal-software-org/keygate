"""A throwaway SSH server on 127.0.0.1 for the keygate-ssh end-to-end test. It takes publickey logins, one after another,
until it is stopped or its time is up. A command gets one line of text; there is no file transfer.

usage: python3 -I e2e-ssh-sshd.py HOST_KEY_FILE PUBLIC_KEY_BASE64 PORT_FILE
"""

import socket
import sys
import threading
import time

import paramiko


class Server(paramiko.ServerInterface):
    def __init__(self, wanted):
        self.wanted = wanted

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        if key.get_base64() != self.wanted:
            return paramiko.AUTH_FAILED
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        channel.send(b"hello from the test server\n")
        channel.send_exit_status(0)
        threading.Timer(0.3, channel.close).start()
        return True


def serve(connection, host_key, wanted):
    transport = paramiko.Transport(connection)
    transport.add_server_key(host_key)
    try:
        transport.start_server(server=Server(wanted))
    except (paramiko.SSHException, EOFError):
        return
    channel = transport.accept(20)
    print("authenticated" if transport.is_authenticated() else "not authenticated", flush=True)
    end = time.monotonic() + 10
    while channel and not channel.closed and time.monotonic() < end:
        time.sleep(0.05)
    transport.close()


def main():
    host_key = paramiko.Ed25519Key.from_private_key_file(sys.argv[1])
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(1)
    with open(sys.argv[3], "w") as out:
        out.write(str(listener.getsockname()[1]))
    end = time.monotonic() + 150
    while time.monotonic() < end:
        try:
            connection, _ = listener.accept()
        except TimeoutError:
            continue
        connection.settimeout(None)
        threading.Thread(target=serve, args=(connection, host_key, sys.argv[2]), daemon=True).start()


main()
