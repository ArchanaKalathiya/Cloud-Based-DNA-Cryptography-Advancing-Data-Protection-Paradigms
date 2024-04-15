# Libraries for cryptographic operations
import time
import tkinter as tk
from tkinter import messagebox
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from PIL import Image, ImageTk
import base64
# Libraries for image operations and DNA coding
import cv2
import os
import numpy as np
import boto3

# Function to generate a unique encrypted file name
def get_encrypted_file_name(original_file_name, data_type):
    # Use the original file name if the data type is not 'text'
    if data_type != 'Text':
        return original_file_name
    # For 'text' data type, append 'signed_data.txt'
    else:
        return 'signed_data.txt'

# Function to upload a file to S3 with a dynamic file name
def upload_to_s3(bucket_name, local_file_path, s3_file_name):
    s3 = boto3.resource('s3')
    try:
        s3.Bucket(bucket_name).upload_file(local_file_path, s3_file_name)
        print(f"File {local_file_path} uploaded to S3 bucket")
    except boto3.exceptions.S3UploadFailedError as e:
        print(f"Upload failed: {e}")

# Step 1: DNA Digital Coding
def data_to_dna(data):
    #This part checks if the input data is a string. If it is, it converts the string into bytes
    if isinstance(data, str):
        data = data.encode()
         
    # Define mapping of binary data to DNA bases
    binary_map = {
        '00': 'A',
        '01': 'T',
        '11': 'C',
        '10': 'G'
    }
    
    # Convert data bytes to binary, ensures that the binary string is 8 characters long, padding with zeros if necessary.
    binary_data = ''.join(format(byte, '08b') for byte in data)
    
    # Convert binary representation to DNA sequence using the defined mapping
    dna_sequence = ''.join([binary_map[binary_data[i:i+2]] for i in range(0, len(binary_data), 2)]) #binary_map[binary_data[i:i+2]] finds the corresponding DNA base for the 2-bit segment.
    
    return dna_sequence

# Step 2: Key Combination 
def generate_keys():
    # Generate private key using RSA
    private_key = rsa.generate_private_key( 
        public_exponent=65537, #This sets the public exponent value for the RSA algorithm. 65537 is a commonly used value because it's a prime number and offers a balance between security and computational efficiency.
        key_size=2048, #This sets the size of the key to 2048 bits. A larger key size is generally more secure
        backend=default_backend() #This specifies the cryptographic backend to use.
    )
    # Extract the public key from the private key
    public_key = private_key.public_key()
    
    # Save keys to files
    with open("private_key.pem", "wb") as f: #This line opens a file named private_key.pem in binary write mode (wb).
        f.write(private_key.private_bytes( 
            encoding=serialization.Encoding.PEM, #Specifies that the key should be encoded using the PEM format.
            format=serialization.PrivateFormat.PKCS8, #Specifies that the PKCS#8 format should be used for the private key.
            encryption_algorithm=serialization.NoEncryption() #Specifies that no encryption should be used when saving the private key.
        ))
    # Save public key to a file   
    with open("public_key.pem", "wb") as f: #This line opens another file named public_key.pem in binary write mode to save the public key.
        f.write(public_key.public_bytes( #This method call serializes the public key to bytes.
            encoding=serialization.Encoding.PEM, #Specifies that the key should be encoded using the PEM format.
            format=serialization.PublicFormat.SubjectPublicKeyInfo #The format used for the public key is SubjectPublicKeyInfo, a standard format for storing public keys.
        ))
    
    return private_key, public_key

# Step 3: DNA Steganography
def embed_dna_into_image(image_path, data_bytes): #This line defines the function, which takes in two arguments: image_path (path to the image in which data will be embedded) and data_bytes (the binary data to be embedded in the image).
    # Convert bytes to binary string.Each byte is represented as an 8-character binary string using the format function. The result is a concatenated string of all these binary strings.
    binary_data = ''.join(format(byte, '08b') for byte in data_bytes)
    
    # Load the image
    image = cv2.imread(image_path) #This line uses the imread function from the cv2 module (from the OpenCV library) to read the image at the given path, resulting in a multi-dimensional numpy array representing the image.
    
    # Flatten the image array and create a mutable copy
    flat_image_array = image.flatten() #The flatten method is called on the image array to collapse it into a one-dimensional array. This simplifies the process of iterating over the pixels.
    flat_image_array.setflags(write=1) #This line ensures that the flat_image_array is writable.This line ensures that the array can be modified.
    
    # This checks whether the image has enough pixels to embed the binary data. If not, an error is raised.
    if len(binary_data) > len(flat_image_array):
        raise ValueError("Data is too large to be embedded in the image")
    
    # Embed the binary data into the image's least significant bits
    for i in range(len(binary_data)):
        #For each bit, it modifies the least significant bit of the corresponding pixel in the flat_image_array. 
        if binary_data[i] == '0':
            flat_image_array[i] &= ~1  # Set the least significant bit to 0
        else:
            flat_image_array[i] |= 1   # Set the least significant bit to 1
            
    # Reshape the flat array to the original image shape
    image_with_data = flat_image_array.reshape(image.shape)
    
    # Save the new image
    new_image_path = "New.png"
    cv2.imwrite(new_image_path, image_with_data)
    
    #The path to the newly saved image is returned.
    return new_image_path

# Step 4: Graphical Password
def derive_key_from_password(graphical_password, salt=None):
    if isinstance(graphical_password, str):  # Check if the password is a string
        password_bytes = graphical_password.encode()  # If it's a string, encode it to bytes
    else:
        password_bytes = graphical_password  # If it's already bytes, leave it as it is
    #This block checks whether the graphical_password is a string. If it is, it encodes it into bytes. 
    # If it's already in byte format, it leaves it as it is.
    if not salt:
        salt = b"\x00" * 16
    
    kdf = PBKDF2HMAC( #Instance is created , Password-Based Key Derivation Function 2
        algorithm=hashes.SHA256(), # Key derivation function that applies a pseudorandom function (here, SHA256) to the input password along with a salt, repeating the process for many iterations.
        length=32, # Derived key length is 32 bytes
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    # The key is derived from the byte-encoded password and returned.
    key = kdf.derive(password_bytes)
    return key

def encrypt_with_aes(key, data): #The function takes a key and data as inputs for encryption.
    cipher = AES.new(key, AES.MODE_CBC) #An AES cipher object is created with the given key and in CBC (Cipher Block Chaining) mode.
    ct_bytes = cipher.encrypt(pad(data, AES.block_size)) # The data is padded to match the AES block size, and then encrypted. The resulting ciphertext is stored as bytes.
    iv = cipher.iv # The initialization vector (IV) used in the encryption process is retrieved. The IV ensures that the encryption is unique even when the same data is encrypted multiple times.
    return iv + ct_bytes  # Prepend IV to ciphertext for use during decryption

IMAGE_DIRECTORY_PATH = "C:/Downloads/DNA/final/graphical images"
IMAGE_SYMBOLS = {str(i + 1): os.path.join(IMAGE_DIRECTORY_PATH, f) 
                 for i, f in enumerate(sorted(os.listdir(IMAGE_DIRECTORY_PATH), 
                                               key=lambda x: int(x.split('.')[0])))}

selected_images = []

def on_image_click(event, image_id, image_label):
    if image_id in selected_images: 
        selected_images.remove(image_id)
        image_label.config(borderwidth=0)
    else:
        selected_images.append(image_id)
        image_label.config(borderwidth=2, relief="solid")

def confirm_selection(root):
    if selected_images:
        root.quit()
    else:
        messagebox.showwarning("Warning", "No images selected!")

def create_gui(root):
    top_level = tk.Toplevel(root)  # Use Toplevel() instead of Tk()

    top_level.title("Graphical Password Selection")
    top_level.configure(bg='lightblue')
    images_per_row = 6
    
    for i, (image_id, image_file) in enumerate(IMAGE_SYMBOLS.items()):
        image = Image.open(image_file)
        image = ImageTk.PhotoImage(image)
        image_label = tk.Label(top_level, image=image)
        image_label.image = image
        
        row = i // images_per_row
        col = i % images_per_row
        
        image_label.grid(row=row, column=col)
        
        image_label.bind("<Button-1>", lambda event, img_id=image_id, img_label=image_label: on_image_click(event, img_id, img_label))

    confirm_button = tk.Button(top_level, text="Confirm", command=lambda: confirm_selection(top_level),
                               bg='green', fg='white', font=('Helvetica', 12, 'bold'))
    confirm_button.grid(row=row+1, column=0, columnspan=images_per_row, pady=10)

    top_level.mainloop()
    return selected_images

# Step 5: Digital Signature
def sign_data(private_key, data):
    signature = private_key.sign( #Digitally signing the provided data using the given private_key.
        data, #Argument specifies the data that needs to be signed.
        padding.PSS( #The Probabilistic Signature Scheme (PSS) will be used for padding. PSS is a popular and secure padding scheme used with RSA signatures.
            mgf=padding.MGF1(hashes.SHA256()), # The mask generation function (MGF) to be used with PSS. Here, MGF1 is being used with SHA-256 as the hash algorithm. MGF1 is a widely-used MGF.
            salt_length=padding.PSS.MAX_LENGTH # Sets the length of the salt to be used in the PSS padding.Indicates that the maximum permissible salt length for the given RSA key size and hash function should be used. 
        ),
        hashes.SHA256() #Specifies that the SHA-256 hash function will be used to generate a cryptographic hash of the data before signing. This is a standard practice to ensure that the data being signed is of a fixed length, regardless of its actual size.
    )
    return signature #Returns the digital signature produced by the private key.
def encrypt_data(data_bytes, graphical_password):
    # Convert data to DNA sequence
    dna_data = data_to_dna(data_bytes)
    
    # Print the DNA sequence
    print(f"DNA Sequence: {dna_data}")  # This line will print the DNA sequence
    
    # Save the original data that will be signed
    with open("Original.txt", "wb") as original_data_file:
        original_data_file.write(data_bytes)
    
    # Derive a key from the graphical password (selected images)
    derived_key = derive_key_from_password(graphical_password)
    print(f"Encryption - Derived Key: {derived_key.hex()}") 
    
    # Encrypt the DNA data using the derived key
    encrypted_dna_data = encrypt_with_aes(derived_key, dna_data.encode())

    # Embed the encrypted DNA sequence into an image
    stego_image = embed_dna_into_image("C:/Downloads/DNA/final/base_image.png", encrypted_dna_data)
    print(f"Steganographed image has been saved as: {stego_image}")

    # Generate keys and sign original data
    private_key, _ = generate_keys()
    signature = sign_data(private_key, data_bytes)

    # Save the signature to a file
    with open("signature.pem", "wb") as signature_file:
        signature_file.write(signature)

    return encrypted_dna_data, signature

# Main encryption and upload routine
def main():
    # Prompt user for data input
    data_type = input("Enter the type of data (Text/Pdf/Document/Image): ").lower()
    data_bytes = None
    original_file_path = ""
    
    # For text data:
    if data_type == "Text":
       data = input("Enter the text you want to encrypt: ")
       data_bytes = data.encode() # Encode the text data to bytes
       original_file_path = "Signed_data.txt"  # A name for text input

    # For binary files:
    elif data_type in ["Pdf", "Document","Image"]:
     original_file_path = input("Enter the path to your {} file: ".format(data_type))
     with open(original_file_path, "rb") as file:  # Open the file in binary mode
        data_bytes = file.read()
    else:
        print("Invalid data type!")
        return
    
    create_gui()
    print(f"Selected Images: {selected_images}")
    # Encrypt data using the selected images as the graphical password
    
    graphical_password = ';'.join(selected_images)  # Converting image IDs to a string
    encrypted_data, signature = encrypt_data(data_bytes, graphical_password.encode())
    print(f"Graphical Password used for encryption: {graphical_password}")  # New line to print the graphical password
    
    # For demonstration, print encrypted data and signature
    print("Encrypted Data:", encrypted_data)
    print("Signature:", signature)
    print("Encryption completed successfully.")

# Save the graphical password to a file (you can encrypt it further if needed)
    with open("graphical_password.txt", "w") as password_file:
      password_file.write(graphical_password)

    # Now, we use the original file path to generate a unique file name for the encrypted file
    encrypted_file_name = get_encrypted_file_name(original_file_path)
    encrypted_file_path =  encrypted_file_name

    # Assuming encrypted_data is the result of your encryption function
    with open(encrypted_file_path, "wb") as encrypted_file:
        encrypted_file.write(encrypted_data)  

    # Upload the encrypted file to S3
    bucket_name = 'dnacryptography' 
    upload_to_s3(bucket_name, encrypted_file_path, encrypted_file_name)
    
    # Upload the signature file to S3
    signature_file_name = "signature.pem"
    upload_to_s3(bucket_name, signature_file_name, signature_file_name)
    
    # Upload the public_key file to S3
    pk_file_name = "public_key.pem"
    upload_to_s3(bucket_name, pk_file_name, pk_file_name)
    
    # Upload the graphical_password file to S3
    gp_file_name = "graphical_password.txt"
    upload_to_s3(bucket_name, gp_file_name, gp_file_name)
      
if __name__ == "__main__":
    main()