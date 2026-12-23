"""127.0.0.1:<port> here to 127.0.0.1:<port> inside a namespace: the harness reads the nodes' own API."""
import os, socket, sys, threading
ns, port = sys.argv[1], int(sys.argv[2])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", port)); srv.listen(64)
fd = os.open(f"/run/netns/{ns}", os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET)  # the listener stays where it was made
def pump(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
while True:
    c, _ = srv.accept()
    try: u = socket.create_connection(("127.0.0.1", port), 5)
    except OSError: c.close(); continue
    u.settimeout(None)  # the wait was for the connection: an answer may take its time
    for x, y in ((c, u), (u, c)): threading.Thread(target=pump, args=(x, y), daemon=True).start()
