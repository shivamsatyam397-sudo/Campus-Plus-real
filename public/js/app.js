document.documentElement.classList.add("js");

const header = document.querySelector("header");
const menuButton = document.querySelector(".menu-btn");

menuButton?.addEventListener("click", () => {
  const open = header.classList.toggle("open");
  menuButton.setAttribute("aria-expanded", String(open));
});

// Badi image upload se pehle hi rok do
const fileInput = document.querySelector("input[type=file][data-max-mb]");
fileInput?.addEventListener("change", () => {
  const limit = Number(fileInput.dataset.maxMb) * 1024 * 1024;
  if (fileInput.files[0]?.size > limit) {
    alert(`Image must be under ${fileInput.dataset.maxMb} MB.`);
    fileInput.value = "";
  }
});
