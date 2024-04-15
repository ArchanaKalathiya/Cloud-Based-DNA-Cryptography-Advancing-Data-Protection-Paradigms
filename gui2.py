import tkinter as tk
import sys,time,os,textwrap
from tkinter import font
# from tkinter.tix import IMAGETEXT
import botocore, boto3,time,threading
from botocore.exceptions import ClientError
from io import BytesIO
from customtkinter import *
from tkinter import *
from tkinter import PhotoImage
from tkinter.ttk import *
from botocore.exceptions import ClientError
from tkinter import filedialog, messagebox, ttk, simpledialog, scrolledtext
from PIL import Image, ImageTk
from Encryption import encrypt_data, create_gui, upload_to_s3, get_encrypted_file_name
from Decryption import verify_graphical_password, decrypt_data, determine_data_type, extract_data_from_image


# Global variable to store the selected data type and file path
selected_data_type = ""
selected_file_path = ""
words = ["DNA Cryptography", "Secure Data", "Cloud Computing", "Encryption"]

def time_consuming_task():
    time.sleep(5) 

def update_progress(show=True):
    if show: 
        pb1.pack(expand=True)  # Show the progress bar
        for _ in range(5):
            pb1.step(20)  # Increase progress bar by 20 units
            root.update_idletasks()  # Update the GUI
            time.sleep(1)  # Pause for 1 second
        pb1.pack_forget()   
    else : pb1.pack_forget()

def start_progress_thread():
    root.after(0, update_progress)
    # threading.Thread(target=update_progress).start()

def select_data_type(selected_value):
    global selected_data_type
    selected_data_type = selected_value

    if selected_data_type == "Text":
        text_entry.config(state=tk.NORMAL)
        browse_button.config(state=tk.DISABLED)
    else:
        text_entry.config(state=tk.DISABLED)
        browse_button.config(state=tk.NORMAL)

def browse_file():
    global selected_file_path
    selected_file_path = filedialog.askopenfilename()
    file_label.config(text=f"Selected File: {selected_file_path}")

def continue_button_clicked():
    global selected_data_type, selected_file_path
    
    if selected_data_type == "":
        messagebox.showerror("Error", "Please select a data type.")
        return

    if selected_data_type == "Text":
        data = text_entry.get("1.0", tk.END).encode()  # Convert text to bytes
    else:
        data_file_path = selected_file_path
        with open(data_file_path, "rb") as file:
            data = file.read()

    # Call the create_gui function to get selected images
    selected_images = create_gui(root)
    
    if not selected_images:
        messagebox.showerror("Error", "Please select a graphical password.")
        return

    graphical_password = ';'.join(map(str, selected_images))  # Convert selected images to a string
    try:
        encrypted_data, signature = encrypt_data(data, graphical_password.encode())
    except Exception as e:
        messagebox.showerror("Encryption Error", f"Encryption failed: {str(e)}")
        return

    # Display encryption completed message
    messagebox.showinfo("Encryption Completed", "Encryption completed successfully.")

    # Save the graphical password to a file (you can encrypt it further if needed)
    with open("graphical_password.txt", "w") as password_file:
        password_file.write(graphical_password)

    # Use the custom naming function based on data type
    encrypted_file_name = get_encrypted_file_name(os.path.basename(selected_file_path), selected_data_type)
    encrypted_file_path = encrypted_file_name
    
    with open(encrypted_file_path, "wb") as encrypted_file:
        encrypted_file.write(encrypted_data)

    bucket_name = 'dnacryptography'
    uploaded_message = f"{encrypted_file_name} uploaded successfully on cloud"
    messagebox.showinfo("Files Uploaded", uploaded_message)
    
    upload_to_s3(bucket_name, encrypted_file_path, encrypted_file_name)
    upload_to_s3(bucket_name, "signature.pem", "signature.pem")
    upload_to_s3(bucket_name, "public_key.pem", "public_key.pem")
    upload_to_s3(bucket_name, "graphical_password.txt", "graphical_password.txt")
    
#DECRYPTION FRAME
def download_from_s3(bucket_name, s3_file_name, local_file_path):
    s3 = boto3.client('s3')
    try:
        s3.download_file(bucket_name, s3_file_name, local_file_path)
    except botocore.exceptions.ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == '404':
            print(f"File {s3_file_name} does not exist in bucket {bucket_name}.")
        else:
            print(f"An error occurred: {e}")

def continue_button_clicked_decryption():
    global selected_images

    # Get the file name to decrypt from the entry widget
    encrypted_file_name_s3 = decryption_file_entry.get()

    if encrypted_file_name_s3.strip() == "":
        messagebox.showwarning("Warning !", "Please enter the name of the file to decrypt.")
        return

    encrypted_file_path_local = encrypted_file_name_s3

    try:
        # Download files from S3 bucket
        download_from_s3(bucket_name, encrypted_file_name_s3, encrypted_file_path_local)
        file_message = (f"File {encrypted_file_name_s3}  downloaded")
        messagebox.showinfo("File downloaded",file_message)
        # Extract data from the image
        encrypted_data = extract_data_from_image("New.png")

        with open("signature.pem", "rb") as signature_file:
            signature = signature_file.read()

        selected_images = create_gui(root)

        if not selected_images:
            messagebox.showerror("Error", "Please select a graphical password.")
            return

        graphical_password = ';'.join(map(str, selected_images))

        # Load the expected hash of the graphical password (this should be securely stored)
        with open("graphical_password.txt", "r") as graphical_file:
            expected_hash = graphical_file.read().strip()

        # Verify the graphical password
        if not verify_graphical_password(graphical_password, expected_hash):
            graphical_message = "Graphical password verification failed. Please select the correct images."
            messagebox.showinfo("Graphical Password Error", graphical_message)
            return  # Terminating the program  

        try:
            decrypted_data = decrypt_data(encrypted_data, graphical_password, signature)
        except Exception as e:
            messagebox.showerror("Decryption Error", f"Decryption failed: {str(e)}")
            return

        if decrypted_data:
            data_type = determine_data_type(decrypted_data)

            # Display decryption success on the interface
            decryption_success_message = f"Decryption completed successfully."
            messagebox.showinfo("Decryption Completed", decryption_success_message)

            decrypted_file_path = download_decrypted_file(decrypted_data, data_type)

            if data_type == 'Text':
                decrypted_text = decrypted_data.decode('utf-8')
                text_display_label = tk.Label(decryption_frame,bg="#000000",fg="#FFFAFA",font=("Helvetica", 14, "bold"), text=f"Decrypted Text: {decrypted_text}")
                text_display_label.pack()
            else:
                decrypted_file_path = download_decrypted_file(decrypted_data, data_type)
                if decrypted_file_path:
                    # Add a button to trigger the download
                    download_button = tk.Button(decryption_frame, bg="#42273C", fg="#FFFAFA", font=("Helvetica", 14),text="Download Decrypted File", command=lambda: download_file(decrypted_file_path))
                    download_button.pack()
                else:
                    decryption_success_message += f" Decrypted {data_type} saved to: {decrypted_file_path}"
                    messagebox.showinfo("Decryption Completed", decryption_success_message)
        else:
            print("Decryption Failed")

    except Exception as e:
        messagebox.showerror("Error", f"An error occurred: {str(e)}")

# Usage
bucket_name = 'dnacryptography'
signature_file_name_s3 = 'signature.pem'
public_key_file_name_s3 = 'public_key.pem'
graphical_password_hash_file_name_s3 = 'graphical_password.txt'

# Local paths
signature_file_path_local = signature_file_name_s3
public_key_file_path_local = public_key_file_name_s3
graphical_password_hash_file_path_local = graphical_password_hash_file_name_s3

# Download files
download_from_s3(bucket_name, signature_file_name_s3, signature_file_path_local)
download_from_s3(bucket_name, public_key_file_name_s3, public_key_file_path_local)
download_from_s3(bucket_name, graphical_password_hash_file_name_s3, graphical_password_hash_file_path_local)
    
def download_decrypted_file(decrypted_data, data_type):
    if decrypted_data:
        if data_type in ['pdf', 'docx', 'jpg', 'png']:
            decrypted_file_path = f"Decrypted.{data_type}"
            with open(decrypted_file_path, "wb") as file:
                file.write(decrypted_data)
            print(f"Decrypted {data_type.upper()} saved to:", decrypted_file_path)
            return decrypted_file_path
    else:
        print("Decryption Failed")
        return None

def download_file(file_path):
    download_location = filedialog.asksaveasfilename(defaultextension=".", filetypes=[("All Files", ".")])
    
    if download_location:
        try:
            with open(file_path, 'rb') as file:
                content = file.read()
            with open(download_location, 'wb') as download_file:
                download_file.write(content)
            messagebox.showinfo("Download Completed", f"File downloaded successfully: {download_location}")
        except Exception as e:
            messagebox.showerror("Download Error", f"Download failed: {str(e)}")

def fly_in(widget):
    initial_x = widget.winfo_x()  # Get the initial x-coordinate of the widget
    widget.place(x=-initial_x, y=screen_height // 2, anchor="w")  # Place the widget outside the screen
    widget.update()
    for x in range(0, initial_x + 1, 10):  # Fly in until the initial position is reached
        widget.place(x=-x, y=screen_height // 2, anchor="w")
        widget.update_idletasks()
        time.sleep(0.01)

def justify_text(text_widget):
    text_widget.tag_configure("justify", justify='center')  # Create a tag with center justification
    text_widget.insert(tk.END, 
                       "Welcome to CloudDNA, where innovation meets security to revolutionize the way data is protected in the digital era. As cloud computing continues to reshape the landscape of information technology, the need for robust data security solutions has never been more critical. At CloudDNA, we are at the forefront of advancing data protection paradigms through our pioneering Cloud-Based DNA Cryptography technology.",
                       "justify")  # Apply the tag to the text


def update_label_text(label, text_list, index=0, word_index=0, char_index=0):
    if index < len(text_list):
        current_text = text_list[index]
        label.config(text="Welcome to the world of " + current_text[:char_index+1])
        label.config(font=("Monotype Corsiva", 20, "bold","italic"))
        if char_index < len(current_text) - 1:
            # If the word is being displayed, increment char_index
            label.after(100, update_label_text, label, text_list, index, word_index, char_index + 1)
        else:
            # If the word is fully displayed, move to the next word
            label.after(1050, update_label_text, label, text_list, (index + 1) % len(text_list), 0, 0)
    else:
        label.after(1000, update_label_text, label, text_list, 0, 0, 0)

def switch_to_main_frame():
    encryption_frame.pack_forget()
    decryption_frame.pack_forget()
    home_frame.pack()
    

def switch_to_encryption_frame():
    home_frame.pack_forget()
    decryption_frame.pack_forget()
    encryption_frame.pack(side=tk.TOP, padx=40, pady=40)

def switch_to_decryption_frame():
    home_frame.pack_forget()
    encryption_frame.pack_forget()
    decryption_frame.pack(side=tk.TOP, padx=40, pady=40)
    

root = tk.Tk()
root.title("Cloud-based DNA Cryptography")

# Do not change this 
space_to_left=tk.Label(root,text="Welcome to the world of DNA ",bg="#000000",fg="black")
space_to_left.pack(side=tk.LEFT,pady=50)

# Menu 
menubar=tk.Menu(root,bg="#42273C",fg="#FFFAFA")
root.config(menu=menubar)

file_menu=tk.Menu(menubar,tearoff=False)
encrypt_menu=tk.Menu(menubar,tearoff=False)
decrypt_menu=tk.Menu(menubar,tearoff=False)
menubar.add_cascade(label="File",menu=file_menu)
menubar.add_cascade(label="Encrypt your data",menu=encrypt_menu,command=switch_to_encryption_frame)
menubar.add_cascade(label="Decrypt your data",menu=decrypt_menu,command=switch_to_decryption_frame)

# Create a themed menu
themed_menubar = ttk.Style()
themed_menubar.theme_use('clam')  # Choose a theme (you can try other available themes)
themed_menubar.configure("MenuBar", background="#42273C", foreground="#FFFAFA")  # Set background and foreground colors

# Apply themed menu to the menu bar
themed_menubar.configure("Menu", background="#42273C", foreground="#FFFAFA")  # Set background and foreground colors for menu items
themed_menubar.configure("MenuItem", background="#42273C", foreground="#FFFAFA")  # Set background and foreground colors for menu items

menubar.config(bg="#42273C", fg="#FFFAFA",font=("Lucida Fax",8,"bold"))
file_menu.config(bg="#42273C", fg="#FFFAFA",font=("Lucida Fax",8,"bold"))
encrypt_menu.config(bg="#42273C", fg="#FFFAFA",font=("Lucida Fax",8,"bold"))
decrypt_menu.config(bg="#42273C", fg="#FFFAFA",font=("Lucida Fax",8,"bold"))

#command to switch to home page
file_menu.add_command(label='Home Page',command=switch_to_main_frame)

file_menu.add_command(label='Exit',command=root.destroy)

#command for encrypt menu
encrypt_menu.add_command(label='Encrypt', command=switch_to_encryption_frame)

# Commands for decrypt menu
decrypt_menu.add_command(label='Decrypt', command=switch_to_decryption_frame)

# Get the screen width and height
screen_width = root.winfo_screenwidth()
screen_height = root.winfo_screenheight()


# Set the size of the root window
root.geometry(f"{screen_width}x{screen_height}")
root.configure(background="#000000")
style = ttk.Style()         
style.configure("Encrypt.TButton", bg="#42273C", fg="#FFFAFA", font=("Helvetica", 12,"bold"))
style.configure("Decrypt.TButton",  bg="#42273C", fg="#FFFAFA", font=("Helvetica", 12,"bold"))

style.configure("Browse.TButton",bg="#42273C", fg="#FFFAFA", font=("Helvetica", 12, "bold"))
style.configure("Continue.TButton", bg="#42273C", fg="#FFFAFA", font=("Helvetica", 12 , "bold"))
style.configure("TLabel",forbackground="black",background="#000000",fg="#fffafa",font=("Helvetica", 12, "bold"))
style.configure("TEntry",forbackground="black",background="#000000",fg="#fffafa",font=("Helvetica", 12))


background_image = Image.open("C:/Downloads/DNA/final/dnalogo1.jpg")
# Resize the image to fit the screen resolution
background_image = background_image.resize((screen_width, screen_height), Image.LANCZOS)
background_image = ImageTk.PhotoImage(background_image)
background_label = tk.Label(root, image=background_image)
background_label.place(x=0, y=0, relwidth=1, relheight=1)

home_frame = tk.Frame(root,bg="#000000")
encryption_frame = tk.Frame(root,bg="#000000")
decryption_frame = tk.Frame(root,bg="#000000")


italic_font = font.Font(family="Monotype Corsiva", size=20, weight="bold",slant="italic")

# Widgets for home frame
welcome_label = tk.Label(home_frame, text="Welcome to the world of ", bg="#000000", fg="#FFFAFA", font=("Helvetica", 20, "bold"))
welcome_label.pack(side=tk.TOP,pady=75,padx=15)
update_label_text(welcome_label,words)
paragraph_text = tk.Text(home_frame, bg="#000000", fg="#FFFAFA", font=("Lucida Fax", 14), wrap=tk.WORD, height=9, width=55, bd=0)
justify_text(paragraph_text)
paragraph_text.pack(side=tk.TOP,pady=12,padx=1)
encrypt_button = ttk.Button(home_frame, text="Encrypt ->", style="Encrypt.TButton", command=switch_to_encryption_frame)
encrypt_button.pack(side=tk.TOP,pady=25,padx=30)
decrypt_button = ttk.Button(home_frame, text="Decrypt ->", style="Decrypt.TButton", command=switch_to_decryption_frame)
decrypt_button.pack(pady=5,padx=30)


placeholder_label = tk.Label(encryption_frame, bg="#000000")
placeholder_label.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)


# Encryption Frame UI
encryption_heading_label = tk.Label(encryption_frame, bg="#000000",text="Encrypt Your Data",fg="#FFFAFA", font=italic_font)
encryption_heading_label.pack(side=tk.TOP,pady=25,padx=3)

data_type_var = tk.StringVar()
data_type_var.set("")  

data_type_label = ttk.Label(encryption_frame,background="#000000",font=('Helvetica',14,'bold'),foreground="#FFFAFA",text="Select the type of data:")
data_type_label.pack(side=tk.TOP,pady=14,padx=3)

data_type_options = ["Text", "Pdf", "Document", "Image"]
data_type_options_with_text = ["Select"] + data_type_options
data_type_menu = ttk.OptionMenu(encryption_frame, data_type_var, *data_type_options_with_text, command=lambda value: select_data_type(value))
data_type_menu.pack(side=tk.TOP,pady=14,padx=3)

text_entry_label = tk.Label(encryption_frame,bg="#000000",font=(14),fg="#FFFAFA",text="Enter the text:")
text_entry_label.pack(side=tk.TOP,pady=14)

text_entry = tk.Text(encryption_frame,bg="#000000",fg="#fffafa",font=("Helvetica"), height=4, width=38)
text_entry.pack(side=tk.TOP,pady=14) 

file_label = ttk.Label(encryption_frame,background="#000000",font=(14),foreground="#FFFAFA", text="Selected File: None")
file_label.pack(side=tk.TOP,pady=14)

continue_button = ttk.Button(encryption_frame, text="Encrypt", command=continue_button_clicked, style="Continue.TButton")
continue_button.pack(side=tk.TOP,pady=4,padx=5)

browse_button = ttk.Button(encryption_frame, text="Browse", command=browse_file, state=tk.DISABLED, style="Browse.TButton",)
browse_button.pack(side=tk.TOP,pady=3,padx=5)

decrypt_button = ttk.Button(encryption_frame, text="Decrypt ->", style="Decrypt.TButton", command=switch_to_decryption_frame)
decrypt_button.pack(side=tk.TOP,pady=3,padx=5)

# Decryption Frame UI
decryption_heading_label = tk.Label(decryption_frame, text="Decrypt Your Data",bg="#000000",fg="#FFFAFA",font=italic_font)
decryption_heading_label.pack(side=tk.TOP,pady=25)

decryption_file_label = tk.Label(decryption_frame,bg="#000000",fg="#FFFAFA",font=("Helvetica", 14, "bold"),text="Enter the name of the file to decrypt:")
decryption_file_label.pack(side=tk.TOP,pady=10)

decryption_file_entry = tk.Entry(decryption_frame,bg="#000000",fg="#fffafa",font=("Helvetica"),width=40)
decryption_file_entry.pack(side=tk.TOP,pady=10)

decryption_continue_button = ttk.Button(decryption_frame, text="Continue", command=continue_button_clicked_decryption, style="Continue.TButton")
decryption_continue_button.pack()
decryption_continue_button.pack(padx=10,pady=10)



# Create progress bar
pb1 = Progressbar(root, orient=tk.HORIZONTAL, length=100, mode='determinate')
# update_progress(show=False)
start_progress_thread()
time_consuming_task()

home_frame.pack()

root.mainloop()

