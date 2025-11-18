import socket
import threading
from Crypto.Cipher import DES
from Crypto.Hash import SHA256, HMAC
import os
import pickle
import random
from sympy import primerange,primitive_root
#sairam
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

def generate_large_prime():
    while True:
        prime = random.randint(2**10, 2**12)
        if all(prime % i != 0 for i in range(2, int(prime**0.5) + 1)):
            return prime

class Server:
    def __init__(self, host="127.0.0.1", port=5000):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind((host, port))
        self.server.listen(5)
        # Storing encryption keys, session tokens, response ports
        self.clientsInfo = {} 
        ## Store Client specific Sum  
        self.clientSum = {}
        self.blocked_clients = {}
        print(f"Server started on {host}:{port}")

    def handle_client(self, conn, socket_addr):
        print(f"\n[SERVER] Client connected: {socket_addr}")

        try:
            #  Key Exchange Logic (Opcode 10)
            prime = generate_large_prime()
            g = primitive_root(prime)
            private_key = random.randint(1, prime - 1)
            public_key = pow(g, private_key, prime)
            conn.send(pickle.dumps({"opcode": 10, "p": prime, "g": g, "public_key": public_key}))

            data = conn.recv(1024)
            message = pickle.loads(data)

            ## Handle opcode 10
            if message["opcode"] == 10:
                client_pub_key = message["public_key"]
                shared_key = pow(client_pub_key, private_key, prime)
                shared_key_bytes = shared_key.to_bytes(8, "big")

               # print(shared_key)

                key_space = SHA256.new(shared_key_bytes).digest()
                key1 = key_space[:7] + b'\x00'
                key2 = key_space[7:14] + b'\x00'
                session_id = socket_addr[1]  # Use client port as session ID
                self.clientsInfo[session_id] = {"key1": key1, "key2": key2}
                print(f"[SERVER][OPCODE 10] Keys stored for session {session_id}: Key1={key1}, Key2={key2}")

            # Handle Session Token - Opcode 20
            session_token = os.urandom(8)
            encrypted_token = des_encrypt(key1, session_token)
            self.clientsInfo[session_id]["session_token"] = session_token
            conn.send(pickle.dumps({"opcode": 20, "token": encrypted_token}))
            print(f"[SERVER][OPCODE 20] Session token is Sent to {socket_addr}: {session_token}")

            # Handle Encrypted Data - Opcode 30
            while True:
                data = conn.recv(1024)
                if not data:
                    break

                message = pickle.loads(data)
                
                # Handle Client Disconnection (Opcode 50)
                if message["opcode"] == 50:
                    self.disconnect_client(session_id, socket_addr)
                    break  # Stop processing this client

                if message["opcode"] == 30:
                    dataWithSessionID = message["data"]
                    encryptedData = dataWithSessionID[:-8]
                    receivedToken = dataWithSessionID[-8:]
                    if receivedToken != session_token:
                        print(f"Session Token Not Matching ....")
                        self.handle_wrong_attempt(socket_addr)
                        continue
                    received_HMAC = message["hmac"]
                    expected_HMAC = HMAC.new(key2, dataWithSessionID, SHA256).digest()
                    if received_HMAC != expected_HMAC:
                        print(f"HMAC not matched ....")
                        self.handle_wrong_attempt(socket_addr)
                        continue
                    responsePort = message["response_port"]
                    key1 = self.clientsInfo[session_id]["key1"]
                    key2 = self.clientsInfo[session_id]["key2"]
                    session_token = self.clientsInfo[session_id]["session_token"]
                    self.clientsInfo[session_id]["response_port"] = responsePort

                    # Decrypt and process message
                    decrypted_msg = double_des_decrypt(key1, key2, encryptedData).decode()
                    print(f"[SERVER][OPCODE 30] Received message from {socket_addr} is: {decrypted_msg}")

                    # Validate the input format
                    try:
                        numbers = list(map(float, decrypted_msg.split()))
                        if session_id not in self.clientSum:
                            self.clientSum[session_id] = {"sum": 0}

                        batch_sum = sum(numbers)
                        self.clientSum[session_id]["sum"] += batch_sum
                        cumulative_sum = self.clientSum[session_id]["sum"]

                        self.send_response(session_id, responsePort, batch_sum, cumulative_sum)

                    except ValueError:
                        self.handle_wrong_attempt(socket_addr)
                        continue

        except Exception as e:
            print(f"[SERVER] Error handling client {socket_addr}: {e}")
        finally:
            conn.close()
    
    ### Remove client data and log disconnection
    def disconnect_client(self, session_id, socket_addr):
        if session_id in self.clientsInfo:
            del self.clientsInfo[session_id]
        if session_id in self.clientSum:
            del self.clientSum[session_id]
        print(f"[SERVER][OPCODE 50] Client {socket_addr} Disconnected - Session's Data removed.")
    
    ### Handle Malacious clients
    def handle_wrong_attempt(self, socket_addr):
        ip = socket_addr[0]
        self.blocked_clients[ip] = self.blocked_clients.get(ip, 0) + 1
        print(f"[SERVER] WARNING: Invalid data from {socket_addr}. Attempt {self.blocked_clients[ip]}")

    ### Send computed sum back to the client with encryption and HMAC
    def send_response(self, session_id, responsePort, batch_sum, cumulative_sum):
        key1 = self.clientsInfo[session_id]["key1"]
        key2 = self.clientsInfo[session_id]["key2"]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as new_conn:
            try:
                new_conn.connect(("127.0.0.1", responsePort))
                responseMessage = f"{batch_sum:.2f} {cumulative_sum:.2f}".encode()
                # Encrypted Message
                encryptedResponse = double_des_encrypt(key1, key2, responseMessage)
                # HMAC Result
                resultHMAC = HMAC.new(key2, encryptedResponse, SHA256).digest()
                # Send encrypted response + HMAC
                new_conn.send(pickle.dumps({"opcode": 40, "response": encryptedResponse, "hmac": resultHMAC}))
                print(f"[SERVER][OPCODE 40] Response sent to {session_id} (batch_sum={batch_sum}, cumulative_sum={cumulative_sum}) with HMAC")
            except Exception as e:
                print(f"[SERVER][OPCODE 40] Error sending response to session {session_id}: {e}")

    def run(self):
        print("[SERVER] Waiting for clients Connection...")
        while True:
            conn, socket_addr = self.server.accept()
            if socket_addr[0] in self.blocked_clients and self.blocked_clients[socket_addr[0]] >= 3:
                print(f"[SERVER] BLOCKED: Refusing connection from {socket_addr[0]}")
                conn.close()
                continue

            threading.Thread(target=self.handle_client, args=(conn, socket_addr)).start()

if __name__ == "__main__":
    server = Server()
    server.run()
