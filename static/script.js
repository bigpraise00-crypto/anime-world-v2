
document.addEventListener("DOMContentLoaded", function () {

    // Mobile navigation
    const menuToggle = document.getElementById("menuToggle");
    const navLinks = document.getElementById("navLinks");

    if (menuToggle && navLinks) {
        menuToggle.addEventListener("click", function () {
            navLinks.classList.toggle("active");
        });
    }

    // Automatically remove flash messages
    document.querySelectorAll(".flash-message").forEach(function (message) {
        setTimeout(function () {
            message.remove();
        }, 5000);
    });

});
