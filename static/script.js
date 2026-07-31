// =====================================
// AI-Powered Risk Assessment Tool
// Professional JavaScript
// =====================================

// Page Loaded
window.onload = function () {
    console.log("AI-Powered Risk Assessment Tool Loaded Successfully");
};

// ---------------------------
// Logout Confirmation
// ---------------------------
function confirmLogout() {

    return confirm(
        "Are you sure you want to logout?"
    );

}

// ---------------------------
// Validate Risk Form
// ---------------------------
function validateForm() {

    let likelihood =
    document.getElementsByName("likelihood")[0].value;

    let impact =
    document.getElementsByName("impact")[0].value;

    if(
        likelihood < 1 ||
        likelihood > 5
    ){

        alert(
            "Likelihood must be between 1 and 5."
        );

        return false;
    }

    if(
        impact < 1 ||
        impact > 5
    ){

        alert(
            "Business Impact must be between 1 and 5."
        );

        return false;
    }

    return true;

}

// ---------------------------
// Search History
// ---------------------------
function searchTable(){

    let input =
    document
    .getElementById("search")
    .value
    .toUpperCase();

    let table =
    document.getElementById("historyTable");

    if(table==null)
        return;

    let tr =
    table.getElementsByTagName("tr");

    for(let i=1;i<tr.length;i++){

        let show=false;

        let td=
        tr[i].getElementsByTagName("td");

        for(let j=0;j<td.length;j++){

            let txt=
            td[j].innerText;

            if(
                txt.toUpperCase().indexOf(input)>-1
            ){

                show=true;

            }

        }

        tr[i].style.display=
        show?"":"none";

    }

}

// ---------------------------
// Success Notification
// ---------------------------
function successMessage(msg){

    alert(msg);

}

// ---------------------------
// Loading Effect
// ---------------------------
function loading(){

    document.body.style.cursor="wait";

    setTimeout(function(){

        document.body.style.cursor="default";

    },1000);

}

// ---------------------------
// Auto Hide Alerts
// ---------------------------
setTimeout(function(){

    let alertBox=
    document.querySelector(".error");

    if(alertBox){

        alertBox.style.display="none";

    }

},4000);

// ---------------------------
// Button Animation
// ---------------------------
let buttons=
document.querySelectorAll("button");

buttons.forEach(function(btn){

    btn.addEventListener("mouseover",function(){

        btn.style.transform="scale(1.03)";

    });

    btn.addEventListener("mouseout",function(){

        btn.style.transform="scale(1)";

    });

});

// ---------------------------
// Print Report
// ---------------------------
function printReport(){

    window.print();

}