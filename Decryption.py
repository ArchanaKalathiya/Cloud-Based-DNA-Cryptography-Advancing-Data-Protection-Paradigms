# Libraries for cryptographic operations
import tkinter as tk
from tkinter import messagebox
import os
import cv2
import boto3
from botocore.exceptions import ClientError
import numpy as np
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from Crypto.Util.Padding import unpad
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from PIL import Image, ImageTk

def download_from_s3(bucket_name, s3_file_name, local_file_path):
    s3 = boto3.client('s3') #Creates an S3 client object using the boto3 library.
    try:
        # Attempt to download the file from the specified S3 bucket to the local file path
        s3.download_file(bucket_name, s3_file_name, local_file_path)
        #print(f"File {s3_file_name} downloaded from S3 bucket")
    except boto3.exceptions.S3DownloadFailedError as e:
        print(f"Download failed: {e}") # If an S3 download error occurs, print an error message with the specific error details

#Converts a DNA sequence (A, T, C, G) into binary data.
def dna_to_data(dna_sequence): #This line defines a function, that takes a DNA sequence as a string as an argument.
    binary_map = {'A': '00', 'T': '01', 'C': '11', 'G': '10'} #A dictionary called binary_map is initialized. 
    binary_data = ''.join([binary_map[base] for base in dna_sequence]) #This line converts each base in the dna_sequence into its binary representation using the binary_map
    data_bytes = int(binary_data, 2).to_bytes((len(binary_data) + 7) // 8, byteorder='big')
    return data_bytes.rstrip(b"\0") #This line returns the byte data, removing any trailing zero bytes (b"\0"). The .rstrip(b"\0") method trims zero bytes from the end of the byte array

# Extracts LSB (Least Significant Bit) steganography from an image to get hidden data.
def extract_data_from_image(image_path):
    try:
        image = cv2.imread(image_path)
        if image is None:
            raise ValueError("Error reading image. Check the image file path.")
        
        flat_image_array = image.flatten()
        binary_data = ''
        for pixel in flat_image_array:
            binary_data += str(pixel & 1)
        
        data_bytes = int(binary_data, 2).to_bytes((len(binary_data) + 7) // 8, byteorder='big')
        return data_bytes.rstrip(b"\0")
    except Exception as e:
        print(f"Error in extract_data_from_image: {e}")
        return None

# Decrypts data using AES with CBC mode.
def decrypt_with_aes(key, encrypted_data):
    iv, ciphertext = encrypted_data[:16], encrypted_data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_data = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_data

# Verifies a signature against data using the provided public key.
def verify_signature(public_key, signature, original_data_hash):
    try:
        public_key.verify(
            signature,
            original_data_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except:
        return False

#Graphical Password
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

# Compares the selected graphical password against an expected one.
def verify_graphical_password(graphical_password, expected_password):
    # Directly compare the graphical_password with the expected_password
    return graphical_password == expected_password
 
# Decrypts the provided data using a graphical password and checks the signature's validity.
def decrypt_data(encrypted_data, graphical_password, signature):
    # Derive a key from the graphical password (selected images)
    derived_key = derive_key_from_password(graphical_password.encode())
    print(f"Decryption - Derived Key: {derived_key.hex()}")
    
    # Decrypt the DNA data using the derived key
    decrypted_dna_data = decrypt_with_aes(derived_key, encrypted_data)
    decrypted_dna_data = decrypted_dna_data.decode('utf-8')
    
    # Convert the DNA sequence back to the original data
    original_data = dna_to_data(decrypted_dna_data)
      
    # Load the public key
    with open("public_key.pem", "rb") as key_file:
        public_key = serialization.load_pem_public_key(key_file.read(), backend=default_backend())
        
    # Load the original data used for signature
    with open("Original.txt", "rb") as original_file:
     original_data_hash = original_file.read()
    
    # Verify the signature
    signature_verification = verify_signature(public_key, signature, original_data_hash)
    print(f"Signature Verification : {signature_verification}")

    return original_data

# Determine the type of the decrypted data based on file signatures
def determine_data_type(data):
     # Ensure that data is in bytes
    if isinstance(data, str):
        data = data.encode()
    # Check for PDF magic number
    if data.startswith(b"%PDF"):
        return 'pdf'
    
    # Check for DOCX magic number (DOCX files are actually ZIP archives)
    if data.startswith(b"PK"):
        return 'docx'
    
    # Check for JPG/JPEG magic number
    if data.startswith(b"\xFF\xD8\xFF"):
        return 'jpg'
    
    # Check for PNG magic number
    if data.startswith(b"\x89PNG\r\n\x1A\n"):
        return 'png'
    
    # Default to text if no known file signature is found
    return 'Text'

def main():
    # Load encrypted data and signature from files or other sources
    encrypted_data = extract_data_from_image("New.png")
    
    with open("signature.pem", "rb") as signature_file:
        signature = signature_file.read()

    # Create and manage GUI for password input (if applicable)
    create_gui()  # This function needs to be properly defined or imported
    print(f"Selected Images: {selected_images}")
    graphical_password = ';'.join(selected_images)  # Convert image IDs to a string
    print(f"Graphical Password: {graphical_password}") 
    
    # Load the expected hash of the graphical password (this should be securely stored)
    with open("graphical_password.txt", "r") as graphical_file:
        expected_hash = graphical_file.read().strip()

    # Verify the graphical password
    if not verify_graphical_password(graphical_password, expected_hash):
        print("Graphical password verification failed. Please select the correct images.")
        return  # Terminating the program   
    
    # Decrypt the data
    decrypted_data = decrypt_data(encrypted_data, graphical_password, signature)
    
    if decrypted_data:
        # Determine the type of the decrypted data
        data_type = determine_data_type(decrypted_data)
        encrypted_data = extract_data_from_image("New.png")

        # Write the decrypted data to the appropriate file type or display it directly
        if data_type == 'Pdf':
            decrypted_pdf_path = "Decrypted.pdf"
            with open(decrypted_pdf_path, "wb") as pdf_file:
                pdf_file.write(decrypted_data)
            print("Decrypted PDF saved to:", decrypted_pdf_path)
            
        elif data_type == 'Docx':
            decrypted_docx_path = "Decrypted.docx"
            with open(decrypted_docx_path, "wb") as docx_file:
                docx_file.write(decrypted_data)
            print("Decrypted Document saved to:", decrypted_docx_path)
            
        elif data_type == 'jpg':
            decrypted_jpg_path = "Decrypted.jpg"
            with open(decrypted_jpg_path, "wb") as jpg_file:
                jpg_file.write(decrypted_data)
            print("Decrypted Document saved to:", decrypted_jpg_path)   
            
        elif data_type == 'png':
            decrypted_png_path = "Decrypted.png"
            with open(decrypted_png_path, "wb") as png_file:
                png_file.write(decrypted_data)
            print("Decrypted Document saved to:", decrypted_png_path)  
            
        elif data_type == 'Text':
         decrypted_text = decrypted_data.decode('utf-8')  # Decode the bytes to a string
         print("Decrypted Text:", decrypted_text)
            
    else:
        print("Decryption Failed") 
    print("Decryption completed successfully.")  

if __name__ == "__main__":
    main()
