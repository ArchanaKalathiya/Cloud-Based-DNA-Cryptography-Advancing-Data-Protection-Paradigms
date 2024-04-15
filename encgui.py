import tkinter as tk
import os
from tkinter import filedialog, messagebox, ttk
from PIL import Image, ImageTk
from Encryption import encrypt_data, create_gui, upload_to_s3, get_encrypted_file_name

# Global variable to store the selected data type and file path
selected_data_type = ""
selected_file_path = ""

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

# Create the main window
root = tk.Tk()
root.title("Encryption Application")

# Set a custom color scheme
style = ttk.Style()
style.configure("TButton", foreground="white", background="#4CAF50", font=("Helvetica", 10, "bold"))
style.configure("TLabel", foreground="#2c3e50", font=("Helvetica", 12, "bold"))
style.configure("TEntry", font=("Helvetica", 10))

# Add a background image
background_image = ImageTk.PhotoImage(Image.open("C:/Users/simra/Desktop/MAJOR PROJECT/final/dnalogo1.jpg"))
background_label = tk.Label(root, image=background_image)
background_label.place(relwidth=1, relheight=1)

# Create and configure widgets
data_type_var = tk.StringVar()
data_type_var.set("")  # Default selection

data_type_label = tk.Label(root, text="Select the type of data:")
data_type_label.pack()

data_type_options = ["Text", "Image", "Document", "PDF"]
data_type_options_with_text = ["Text"] + data_type_options
data_type_menu = ttk.OptionMenu(root, data_type_var, *data_type_options_with_text, command=lambda value: select_data_type(value))
data_type_menu.pack()

text_entry_label = tk.Label(root, text="Enter the text:")
text_entry_label.pack()

text_entry = tk.Text(root, height=5, width=40)
text_entry.pack()

file_label = tk.Label(root, text="Selected File: None")
file_label.pack()

browse_button = tk.Button(root, text="Browse", command=browse_file, state=tk.DISABLED)
browse_button.pack()

continue_button = tk.Button(root, text="Continue", command=continue_button_clicked)
continue_button.pack()

# Start the main event loop
root.mainloop()

# Close the Tkinter user interface
# root.destroy()