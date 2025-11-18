import socket
import random
import pickle
import os
from Crypto.Cipher import DES
from Crypto.Hash import SHA256, HMAC

# Helper functions
def paddingFn(data):
    padding_len = 8 - len(data) % 8
    return data + bytes([padding_len] * padding_len)

def unPaddingFn(data):
    padding_len = data[-1]
    return data[:-padding_len]

def des_encrypt(key, data):
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(paddingFn(data))

def des_decrypt(key, data):
    cipher = DES.new(key, DES.MODE_ECB)
    return unPaddingFn(cipher.decrypt(data))

def double_des_encrypt(key1, key2, data):
    return des_encrypt(key2, des_encrypt(key1, data))

def double_des_decrypt(key1, key2, data):
    return des_decrypt(key1, des_decrypt(key2, data))

class MaliciousClient:
    def __init__(self, serverHost="127.0.0.1", serverPort=5000):
        self.clientSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.clientSocket.connect((serverHost, serverPort))
        self.serverHost = serverHost
        self.serverPort = serverPort
        self.key1 = None
        self.key2 = None
        self.sessionToken = None

    def start(self):
        try:
            # Key Exchange - Opcode 10
            self.keyExchangeFn()

            # Receive Session Token -Opcode 20
            self.sessionTokenReceiver()

            # Choose malacious operation
            while True:
                attack_type = input("\n[!] Choose an attack:\n"
                                    "1 - Send wrong HMAC\n"
                                    "2 - Send invalid session token\n"
                                    "3 - Send tampered (non-numeric) data\n"
                                    "4 - Exit\n"
                                    "Enter choice: ")

                if attack_type == "1":
                   
                    self.handleWrongHMAC()
                    print("[WARNING] HMAC VERIFICATION FAILED...")
                    #self.clientSocket.send(pickle.dumps({"opcode": 50}))  # Notify server of exit
                    
                elif attack_type == "2":
                    
                    self.handleInvalidSessionToken()
                    print("[WARNING] Session Aunthentication Failed")
                    #self.clientSocket.send(pickle.dumps({"opcode": 50}))  # Notify server of exit
                    
                elif attack_type == "3":
                    
                    self.sendTamperedData()
                    print("[WARNING] Invalid tampered data..")
                   # self.clientSocket.send(pickle.dumps({"opcode": 50}))  # Notify server of exit
                    
                elif attack_type == "4":
                    print("[CLIENT] Exiting...")
                    break
                    # self.clientSocket.send(pickle.dumps({"opcode": 50}))  # Notify server of exit
                    
                else:
                    print("[CLIENT] Invalid choice.")

        except Exception as e:
            print(f"[CLIENT] Error: {e}")
        finally:
            self.clientSocket.close()

    ### Perform Diffie-Hellman key exchange and derive encryption keys
    def keyExchangeFn(self):
        data = self.clientSocket.recv(1024)
        message = pickle.loads(data)
        if message["opcode"] == 10:
            p = message["p"]
            g = message["g"]
            server_public_key = message["public_key"]
            print(f"[CLIENT][OPCODE 10] Received DH params: p={p}, g={g}, server_public_key={server_public_key}")

            private_key = random.randint(1, p - 1)
            public_key = pow(g, private_key, p)
            self.clientSocket.send(pickle.dumps({"opcode": 10, "public_key": public_key}))
            print(f"[CLIENT][OPCODE 10] Sent public key: {public_key}")

            sharedKey = pow(server_public_key, private_key, p)
            shared_key_bytes = sharedKey.to_bytes(8, "big")
            print(f"[CLIENT][OPCODE 10] Computed shared secret: {sharedKey}")

            key_space = SHA256.new(shared_key_bytes).digest()
            self.key1 = key_space[:7] + b'\x00'
            self.key2 = key_space[7:14] + b'\x00'
            print(f"[CLIENT][OPCODE 10] Derived keys: Key1={self.key1}, Key2={self.key2}")
    
    ### Receive and decrypt the session token
    def sessionTokenReceiver(self):
        data = self.clientSocket.recv(1024)
        message = pickle.loads(data)
        if message["opcode"] == 20:
            encrypted_token = message["token"]
            self.sessionToken = des_decrypt(self.key1, encrypted_token)
            print(f"[CLIENT][OPCODE 20] Decrypted session token: {self.sessionToken}")

    ### Send encrypted message with an incorrect HMAC
    def handleWrongHMAC(self):
        
        message = "100".encode()
        encryptedMessage = double_des_encrypt(self.key1, self.key2, message)
        dataAndToken = encryptedMessage + self.sessionToken

        # Generating completely wrong HMAC
        wrong_hmac = os.urandom(32)

        self.clientSocket.send(pickle.dumps({"opcode": 30, "data": dataAndToken, "hmac": wrong_hmac}))
        print("[CLIENT][OPCODE 30] Sent data with WRONG HMAC.")
        #self.serverResponse()
    
    ### Send encrypted message with an invalid session token
    def handleInvalidSessionToken(self):
        message = "200".encode()
        encryptedMessage = double_des_encrypt(self.key1, self.key2, message)

        # Use a completely fake session token
        fakeToken = os.urandom(8)
        dataAndToken = encryptedMessage + fakeToken
        hmac = HMAC.new(self.key2, dataAndToken, SHA256).digest()

        self.clientSocket.send(pickle.dumps({"opcode": 30, "data": dataAndToken, "hmac": hmac}))
        print("[CLIENT][OPCODE 30] Sent data with INVALID SESSION TOKEN.")
    
    ### Send non-numeric data to simulate data tampering
    def sendTamperedData(self):
        message = "HELLO".encode()  # Non-numeric string
        encryptedMessage = double_des_encrypt(self.key1, self.key2, message)
        dataAndToken = encryptedMessage + self.sessionToken
        hmac = HMAC.new(self.key2, dataAndToken, SHA256).digest()

        self.clientSocket.send(pickle.dumps({"opcode": 30, "data": dataAndToken, "hmac": hmac}))
        print("[CLIENT][OPCODE 30] Sent TAMPERED (non-numeric) data.")
    ### Prints response from the server after sending attack data
    def serverResponse(self):
        try:
            response = self.clientSocket.recv(1024)
            if response:
                message = pickle.loads(response)
                print(f"[CLIENT] Server Response: {message}")
        except Exception as e:
            print(f"[CLIENT] Error receiving response: {e}")

if __name__ == "__main__":
    client = MaliciousClient()
    client.start()
