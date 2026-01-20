# Scapy Packet Crafter - TCP SYN Scan
**Student:** Abid Jamal  
**Course:** Advanced Network Security  
**Assignment:** Raw Socket Programming & Protocol Analysis

## Project Scope
This project was part of my Advanced Network Security coursework. We were tasked with understanding the TCP 3-way handshake at a packet level. I used Scapy to manually craft SYN packets and interpret the server's response flags, effectively building a custom stealth scanner.
This project demonstrates **Network Security** fundamentals by manually crafting packets to perform a **TCP SYN Scan** (Stealth Scan). Instead of using a tool like Nmap, this script uses Python's `scapy` library to build the raw IP/TCP headers and interpret the 3-way handshake response.

## Files
*   `syn_scan.py`: The scanner script.

## How to Run

### Prerequisites
```bash
pip install scapy
```
**Note:** Sending raw packets usually requires `sudo` (root privileges) on macOS/Linux.

### Run the Scan
1.  Start a listener (optional) or pick an open port (e.g., if you have a web server on 80).
    *   You can use `nc -l 8080` to open a port for testing.
2.  Run the script:
    ```bash
    sudo python syn_scan.py 8080
    ```

### Expected Output
*   **If Port is Open:**
    ```
    [*] Scanning 127.0.0.1:8080 with TCP SYN packet...
    [+] 8080: OPEN (Received SYN-ACK)
    [*] Sent RST to close connection.
    ```
*   **If Port is Closed:**
    ```
    [-] 8080: CLOSED (Received RST-ACK)
    ```

## Key Learnings
*   **TCP Handshake**: SYN -> SYN-ACK -> ACK (Open) vs SYN -> RST-ACK (Closed).
*   **Raw Sockets**: Understanding how tools like Nmap work "under the hood."
*   **Stealth**: By sending RST instead of the final ACK, we avoid establishing a full connection, which historically avoided some logs (though modern IDSs catch this easily).
