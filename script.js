

// ---------------------------------
// DFIR Investigator JavaScript
// ---------------------------------


// 1. Display a notification message

function showNotification(message) {

    alert(message);

}


// 2. Validate investigation title

function validateCaseTitle(title) {

    if (title.trim().length < 3) {

        return false;

    }

    return true;

}


// 3. Validate email address

function validateEmail(email) {

    const emailPattern =
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    return emailPattern.test(email);

}


// 5. Confirm evidence analysis

function confirmEvidenceAnalysis() {

    return confirm(
        "Do you want to analyze this evidence file?"
    );

}


// 6. Validate investigation form

function validateInvestigationForm(title) {

    if (!validateCaseTitle(title)) {

        showNotification(
            "Investigation title must contain at least 3 characters."
        );

        return false;

    }

    return true;

}

// Check whether the password and confirmation match
function validateRegistrationPasswords() {

    const password = document.getElementById("password").value;

    const confirmPassword =
        document.getElementById("confirm_password").value;

    if (password !== confirmPassword) {

        alert("Passwords do not match!");

        return false;
    }

    return true;
}

// ---------------------------------------
// AJAX: Update Dashboard Statistics
// ---------------------------------------

function updateDashboardStats() {

    // Request the latest statistics from Flask
    fetch("/api/dashboard-stats")

        // Check whether the server returned a successful response
        .then(response => {

            if (!response.ok) {
                throw new Error("Could not retrieve dashboard statistics.");
            }

            return response.json();
        })

        // Receive and process the JSON data
        .then(data => {

            // Update Active Cases
            document.getElementById("active-cases").textContent =
                data.active_cases;

            // Update Total Evidence
            document.getElementById("total-evidence").textContent =
                data.total_evidence;

            // Update Security Alerts
            document.getElementById("total-alerts").textContent =
                data.total_alerts;

            // Update Indicators of Compromise
            document.getElementById("total-iocs").textContent =
                data.total_iocs;

        })

        // Handle errors
        .catch(error => {
            console.error("Dashboard AJAX Error:", error);
        });
}


// ---------------------------------------
// Start Dashboard AJAX
// ---------------------------------------

document.addEventListener("DOMContentLoaded", function () {

    // Check whether the current page is the dashboard
    if (document.getElementById("active-cases")) {

        // Load statistics immediately
        updateDashboardStats();

        // Refresh statistics every 30 seconds
        setInterval(updateDashboardStats, 30000);
    }

});

// ---------------------------------------
// Form validation with readable messages
// ---------------------------------------

// Return an error message for one field, or an empty string
function getFieldError(field) {

    const value = field.value.trim();
    const has = name => field.classList.contains(name);

    if (has("req") && value === "") {
        return "This field is required.";
    }

    if (has("email") && !validateEmail(value)) {
        return "Please enter a valid email address.";
    }

    if (has("min3") && value.length < 3) {
        return "Enter at least 3 characters.";
    }

    if (has("min8") && field.value.length < 8) {
        return "Enter at least 8 characters.";
    }

    if (has("match") &&
        field.value !== document.getElementById("password").value) {
        return "Passwords do not match.";
    }

    return "";
}

// Show or clear the message under a field
function showFieldError(field, message) {

    let note = field.parentNode.querySelector(
        '.field-error[id="' + field.id + '-error"]'
    );

    if (!note) {
        note = document.createElement("span");
        note.className = "field-error";
        note.id = field.id + "-error";
        field.parentNode.insertBefore(note, field.nextSibling);
    }

    note.textContent = message;
}

document.addEventListener("submit", function (event) {

    let valid = true;

    event.target
        .querySelectorAll(".req, .email, .min3, .min8, .match")
        .forEach(field => {

            const message = getFieldError(field);

            showFieldError(field, message);

            if (message) {
                valid = false;
            }
        });

    // Capture phase: stop before any other submit handler runs
    if (!valid) {
        event.preventDefault();
        event.stopPropagation();
    }

}, true);
