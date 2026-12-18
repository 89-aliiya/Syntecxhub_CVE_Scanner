import socket

server = socket.socket()
server.bind(("127.0.0.1", 2222))
server.listen(5)
print("Fake server chal raha hai on 127.0.0.1:2222 ...")

while True:
    client, addr = server.accept()
    client.send(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.2\r\n")
    client.close()