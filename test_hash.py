
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

# Original password
password = "MyPassword123"

# Convert the password into a hash
password_hash = generate_password_hash(password)

# Display the results
print("Original password:", password)
print("Generated hash:", password_hash)

# Test the correct password
print(
    "Correct password:",
    check_password_hash(password_hash, "MyPassword123")
)

# Test an incorrect password
print(
    "Wrong password:",
    check_password_hash(password_hash, "WrongPassword")
)
