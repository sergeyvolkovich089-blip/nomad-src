"""The host's side of rust-net-smoke: TCP and UDP echo on 9001, silence
on 9002, a greeting and the end on 9003."""
import socket
import threading


def serve(port, talk):
    listener = socket.create_server(("127.0.0.1", port))
    def loop():
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=talk, args=(conn,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def echo(conn):
    with conn:
        while data := conn.recv(65536):
            conn.sendall(data)


def silence(conn):
    with conn:
        conn.recv(1)


def bye(conn):
    with conn:
        conn.sendall(b"bye\n")


def udp_echo():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 9001))
    while True:
        data, peer = sock.recvfrom(65536)
        sock.sendto(data, peer)


def start():
    serve(9001, echo)
    serve(9002, silence)
    serve(9003, bye)
    threading.Thread(target=udp_echo, daemon=True).start()


if __name__ == "__main__":
    start()
    threading.Event().wait()
