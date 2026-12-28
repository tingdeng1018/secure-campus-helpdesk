document.addEventListener("DOMContentLoaded", function() {
        const fileInput = document.getElementById("image");
        const defaultUI = document.getElementById("upload-default-ui");
        const successUI = document.getElementById("upload-success-ui");
        const fileNameDisplay = document.getElementById("file-name-display");
        const uploadBox = document.getElementById("upload-box");

        fileInput.addEventListener("change", function(e) {
            if (this.files && this.files.length > 0) {
                const file = this.files[0];
                defaultUI.classList.add("hidden");
                defaultUI.classList.remove("flex");
                successUI.classList.remove("hidden");
                successUI.classList.add("flex");
                fileNameDisplay.textContent = file.name;
                uploadBox.classList.replace("border-gray-700", "border-emerald-500/50");
                uploadBox.classList.replace("hover:border-blue-500", "hover:border-emerald-400");
                uploadBox.classList.replace("bg-[#111]", "bg-emerald-900/10");
            } else {
                defaultUI.classList.remove("hidden");
                defaultUI.classList.add("flex");
                successUI.classList.add("hidden");
                successUI.classList.remove("flex");
                uploadBox.classList.replace("border-emerald-500/50", "border-gray-700");
                uploadBox.classList.replace("hover:border-emerald-400", "hover:border-blue-500");
                uploadBox.classList.replace("bg-emerald-900/10", "bg-[#111]");
            }
        });
    });
