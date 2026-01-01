#!/usr/bin/env python3
import threading
import requests

URL = "http://localhost:1337"
user = "haris"

def book():
    r = requests.get(f"{URL}/acquire", params={"user": user})
    print(r.text)

threads = []
for _ in range(10):
    t = threading.Thread(target=book)
    t.start()
    threads.append(t)

for t in threads:
    t.join()
