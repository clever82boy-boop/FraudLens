import qrcode

url = "https://example.com"

img = qrcode.make(url)
img.save("test_qr.png")

print("Test QR created: test_qr.png")
print(f"Payload: {url}")
