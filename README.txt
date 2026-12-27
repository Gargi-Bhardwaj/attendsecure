AttendSecure - web version
1. Open this folder in VS Code (File > Open Folder).
2. Terminal:  python -m pip install flask "qrcode[pil]"
3. Terminal:  python app.py
4. Browser:   http://127.0.0.1:5000

Default logins (change them in the app):
  Admin    username: admin   PIN: 1234
  Teacher  ID: T01 (CPA, IIC) or T02 (DEF)   PIN: 0000
  Student  ID: S001..S005    PIN: 0000

Students scan the rotating QR with their phone camera (same Wi-Fi).
Phone address: http://<your-laptop-IP>:5000  (the terminal prints it).

Pages:  Check-in Station (pick class, scan student QR or type ID), Sessions (rotating QR),
        Reports (session-wise), Alerts, Students, Teachers, Analytics, Security log, Settings.
