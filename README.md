# Secure Multi-Client Communication

### TEAM MEMBERS

1) Sai Charan 2024202021
2) Rajender Reddy 2024202016
3) Aditya 2024202027

This project demonstrates a secure server-client communication using:

- **Diffie-Hellman (DH)** for key exchange (Opcode 10)
- **Double DES** for encryption
- **HMAC** for message integrity
- **Cumulative sum** handling per client
- **Session token** validation
- **Blocking** malicious IPs after 3 invalid attempts

---


### Key Points

1) As the Diffie Helman generates a Key K, We have passed it to SHA256 and got key k1 and key k2 from this.

2) We have used from `sympy import primerange,primitive_root` to generate the root-primitive root

3) Multithreading is applied on Server Side to handle the multiple clients.

4) Used Double- DDES for encryption and decryption.

5) Generated HMAC using Encrytped Message + Session Token.

6) We are doing cumulative sum and batch sum of that particular clients.


## How to Run

### 1. Start the Server
```sh
python3 server.py
```
Waits for clients, handles multiple connections.
Tracks each client's cumulative sum.

### 2. Start the Client
```sh
python3 client.py
```
Connects to the server.
Continuously sends space-separated numbers until you type `exit`.

## Opcodes (Message Flow)source venv/bin/activate ..., "public_key": ... }
```
#### Client to Server:
```json
{ "opcode": 10, "public_key": ... }
```
##### Example:
```plaintext
[SERVER][OPCODE 10] Keys stored for session 1234: Key1=..., Key2=...
[CLIENT][OPCODE 10] Sent public key: 5678
```

### Opcode 20: Session Token
#### Server → Client:
```json
{ "opcode": 20, "token": <encrypted_session_token> }
```
##### Example:
```plaintext
[SERVER][OPCODE 20] Sent session token: b'\xab\x93...'
[CLIENT][OPCODE 20] Decrypted session token: b'\xfa\x01...'
```

### Opcode 30: Client Encrypted Data
#### Client → Server:
```json
{ "opcode": 30, "data": <encrypted_numbers+token>, "hmac": ..., "response_port": ... }
```
##### Example:
```plaintext
[CLIENT][OPCODE 30] Sent encrypted numbers: 10 15
[SERVER][OPCODE 30] Received message: 10 15
```

### Opcode 40: Server Response
#### Server → Client:
```json
{ "opcode": 40, "response": <encrypted_sum>, "hmac": ... }
```
##### Example:
```plaintext
[SERVER][OPCODE 40] Sent (batch_sum=25.0, cumulative_sum=100.0)
[CLIENT][OPCODE 40] Server response: "25.0 100.0"
```

### Opcode 50: Disconnect
#### Client → Server:
```json
{ "opcode": 50 }
```
##### Example:
```plaintext
[CLIENT][OPCODE 50] Client Disconnected
[SERVER][OPCODE 50] Client (127.0.0.1, 5678) Disconnected
```

## Example Session
Client inputs: `10 20`

Server calculates batch sum = `30`, cumulative sum = `30`, returns opcode `40`.

Client sees: `30.0 30.0`

Client inputs: `exit`

Client sends opcode `50`, closes.

Server logs `[SERVER][OPCODE 50] Client Disconnected`, removes client data.

## Error Handling
- **Invalid Session Token or HMAC** → Server logs incident, warns/blocks IP.
- **Data Tampering** → Server discards data, warns client.
- **Three consecutive invalid attempts** → IP blocked.
   We have developed a new mal.py which helps us to validate the error scenario.



