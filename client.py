import socket
from Crypto.Cipher import DES
from Crypto.Hash import SHA256, HMAC
import pickle
import random
import time


def padding_fn(data):
    padding_len = 8 - len(data) % 8
    return data + bytes([padding_len] * padding_len)

def unpadding_fn(data):
    padding_len = data[-1]
    return data[:-padding_len]

def des_encrypt(key, data):
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(padding_fn(data))

def des_decrypt(key, data):
    cipher = DES.new(key, DES.MODE_ECB)
    return unpadding_fn(cipher.decrypt(data))

def double_des_encrypt(key1, key2, data):
    return des_encrypt(key2, des_encrypt(key1, data))

def double_des_decrypt(key1, key2, data):
    return des_decrypt(key1, des_decrypt(key2, data))

class Client:
    def __init__(self, serverHost="127.0.0.1", serverPort=5000, clientHost="127.0.0.1"):
        self.clientSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.clientSocket.connect((serverHost, serverPort))
        self.serverHost = serverHost
        self.serverPort = serverPort
        self.clientHost = clientHost
        self.response_socket = None
        self.response_port = None
        self.key1 = None
        self.key2 = None
        self.session_token = None

    def start(self):
        try:
            # Key Exchange (Opcode 10)
            self.keyExchangeFn()

            # Receive Session Token (Opcode 20)
            self.sessionTokenReceiver()

            # Setting Up Listening Socket for Server's Response
            self.setUpResponseListener()

            # Taking Data from user
            while True:
                if not self.sendNumbers():
                    self.handle_exit()
                    break
                self.responseListener()

        except Exception as e:
            print(f"[CLIENT] Error: {e}")
        finally:
            self.clientSocket.close()
            if self.response_socket:
                self.response_socket.close()
            print(f"[CLIENT][OPCODE 50] Client Disconnected")
    ### Performing Diffie-Hellman key exchange algorithm
    def keyExchangeFn(self):
        data = self.clientSocket.recv(1024)
        message = pickle.loads(data)
        if message["opcode"] == 10:
            p = message["p"]
            g = message["g"]
            server_pub_key = message["public_key"]
            print(f"[CLIENT][OPCODE 10] Received DH params: p={p}, g={g}, server_public_key={server_pub_key}")

            private_key = random.randint(1, p - 1)
            public_key = pow(g, private_key, p)
            self.clientSocket.send(pickle.dumps({"opcode": 10, "public_key": public_key}))
            print(f"[CLIENT][OPCODE 10] Sent public key: {public_key}")

            sharedKey = pow(server_pub_key, private_key, p)
            shared_key_bytes = sharedKey.to_bytes(8, "big")
            print(f"[CLIENT][OPCODE 10] Computed shared secret: {sharedKey}")

            key_space = SHA256.new(shared_key_bytes).digest()
            ## Padding with null for parity
            self.key1 = key_space[:7] + b'\x00'
            self.key2 = key_space[7:14] + b'\x00'
            print(f"[CLIENT][OPCODE 10] Keys Generated are : Key1={self.key1}, Key2={self.key2}")
    
    ## Receive and decrypt the session token
    def sessionTokenReceiver(self):
        data = self.clientSocket.recv(1024)
        message = pickle.loads(data)
        if message["opcode"] == 20:
            encrypted_token = message["token"]
            self.session_token = des_decrypt(self.key1, encrypted_token)
            print(f"[CLIENT][OPCODE 20] Decrypted session token: {self.session_token}")
    
    ## Setting up socket to listen for the server's response
    def setUpResponseListener(self):
        self.response_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ## It binds to any available port
        self.response_socket.bind((self.clientHost, 0)) 
        self.response_socket.listen(1)
        self.response_port = self.response_socket.getsockname()[1]
        print(f"[CLIENT] Listening for server response on port - {self.response_port}...")

    ### Encrypts the user entered data and send numbers along with HMAC and session token
    def sendNumbers(self):
        numbers = input("[CLIENT] Enter space-separated numbers (or type 'exit' to quit): ").strip().lower()
        if numbers in ["exit"]:
            return False
        encrypted_message = double_des_encrypt(self.key1, self.key2, numbers.encode())
        data_with_token = encrypted_message + self.session_token
        hmac = HMAC.new(self.key2, data_with_token, SHA256).digest()
        self.clientSocket.send(pickle.dumps({"opcode": 30, "data": data_with_token, "hmac": hmac, "response_port": self.response_port}))
        print(f"[CLIENT][OPCODE 30] Sent encrypted numbers with HMAC and response port - {self.response_port}.")
        return True
    
    ### Notify the server before disconnecting
    def handle_exit(self):
        print("[CLIENT][OPCODE 50] Sending disconnect signal to server...")
        try:
            self.clientSocket.send(pickle.dumps({"opcode": 50}))
        except Exception as e:
            print(f"[CLIENT] Error sending exit signal: {e}")

    def responseListener(self):
        conn, addr = self.response_socket.accept()
        print(f"[CLIENT] Connected to server for response: {addr}")
        data = conn.recv(1024)
        if data:
            message = pickle.loads(data)
            if message["opcode"] == 40:
                encryptedResponse = message["response"]
                recievedHMAC = message["hmac"]

                # Verify HMAC before decryption
                expectedHMAC = HMAC.new(self.key2, encryptedResponse, SHA256).digest()
                if recievedHMAC != expectedHMAC:
                    print("[CLIENT][ERROR] Invalid HMAC! Possible tampering detected.")
                    return "exit"

                # Decrypt the response
                decrypted_response = double_des_decrypt(self.key1, self.key2, encryptedResponse).decode()
                print(f"[CLIENT][OPCODE 40] Server response ( Batch Sum, Cumulative Sum): {decrypted_response}")
                return "continue"
            else:
                print(f"[CLIENT] Unexpected opcode: {message['opcode']}")
        conn.close()
        return "exit"

if __name__ == "__main__":
    client = Client()
    client.start()
