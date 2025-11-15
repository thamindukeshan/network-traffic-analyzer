Network Traffic Analyzer (Beginner Project)

This is a simple beginner-friendly Network Traffic Analyzer built using Python.
It captures network packets from your system and displays them in a small dashboard using Streamlit.

The goal of this project was to learn:

    How packet sniffing works

    How protocols appear in network traffic

    How to handle real-time data

    How to build a basic dashboard

This is not a professional tool — it's a learning project to understand networking concepts in a fun way.

  Features

✔ Capture packets from your network interface
✔ Show protocol distribution (TCP, UDP, ICMP, etc.)
✔ Show IP address activity
✔ Simple and clean dashboard
✔ Easy to run locally

Installation

Install Python 3.10+

Install required packages:

    pip install -r requirements.txt


Recommended packages include:

  streamlit
  plotly
  scapy

  How to Run
Step 1: Start the packet capture
    python capture.py

This will start capturing packets in the background.

Step 2: Open the dashboard
    streamlit run dashboard.py

Then open the link Streamlit gives you.

 What I Learned

This project helped me understand:

    Packets and protocols

    How computers communicate in a network

    How packet sniffing tools like Wireshark work internally

    How to build a real-time dashboard

    How to use Python libraries like Scapy, Plotly, and Streamlit

 Notes

The app is for learning, not for deep packet analysis
Requires running with admin/root privileges on some systems
Captured data stays local and is not uploaded anywhere

License

This project is open-source and free for anyone to learn from.