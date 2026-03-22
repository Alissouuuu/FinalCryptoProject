================================================================
    SECURE REMOTE ACCESS PROTOCOL — README
================================================================

REQUIREMENTS
------------
Install the required Python dependencies:

    pip install cryptography argon2-cffi


RUNNING THE PROGRAM
--------------------

1. Open a first terminal and start the server:

    cd FinalProject/NetworkVersion
    python server.py

   The server will display its public key, for example:
       Server public key:
       a3f2c1d4e5b6...

   Keep this terminal open.


2. Open a second terminal and start the client:

    cd FinalProject/NetworkVersion
    python client.py

   Paste the public key displayed by the server when prompted:
       Enter server public key : a3f2c1d4e5b6...


3. Log in with the default credentials:

       Username: admin
       Password: password123


4. You can now send messages to the server.


STOPPING THE SERVER
--------------------
In the server terminal, press Ctrl+C.


NOTES
------
- users.json and server_private_key.pem are generated automatically
  on the first server launch. Do not share server_private_key.pem.

- If the server fails to start with a "WinError 10048" error
  (port already in use), find and kill the process occupying port 5000:

    netstat -ano | findstr :5000
    taskkill /PID <the_number_shown> /F

- If authentication fails, delete users.json and restart the server
  to recreate the default credentials.


TESTING WITHOUT NETWORK (BetaVersion)
---------------------------------------
To test the cryptographic logic only, without sockets:

    cd FinalProject/BetaVersion
    python test.py

================================================================