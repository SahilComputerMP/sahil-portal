require("dotenv").config();

const express = require("express");
const session = require("express-session");
const multer = require("multer");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");


const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024,
    files: 6
  },
  fileFilter: (req, file, cb) => {
    const allowed = [
      "image/jpeg",
      "image/png",
      "image/webp",
      "application/pdf"
    ];

    if (allowed.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("केवल JPG, PNG, WEBP और PDF फाइल स्वीकार हैं।"));
    }
  }
});


const paymentProofUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp"];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error("केवल JPG, PNG और WEBP Screenshot स्वीकार हैं।"));
  }
});

const app = express();
app.set("trust proxy", 1);
app.use(express.static("public"));

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

const supabaseAdmin = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  { auth: { autoRefreshToken: false, persistSession: false } }
);

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production"
  }
}));

function getUserClient(req) {
  return createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_ANON_KEY,
    {
      global: {
        headers: {
          Authorization: `Bearer ${req.session.user.accessToken}`
        }
      }
    }
  );
}

app.get("/", (req, res) => {
  res.render("index");
});

app.get("/retailer/register", (req, res) => {
  res.render("retailer-register", { error: null, success: null });
});

app.post("/retailer/register", async (req, res) => {
  const { full_name, mobile, shop_name, address, email, password } = req.body;

  if (!/^[0-9]{10}$/.test(mobile) || !password || password.length < 8) {
    return res.status(400).render("retailer-register", {
      error: "सही 10 अंकों का मोबाइल नंबर और कम से कम 8 अक्षर का Password डालें।",
      success: null
    });
  }

  try {
    const { data, error } = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: { full_name, mobile, shop_name, address }
      }
    });

    if (error) {
      return res.status(400).render("retailer-register", {
        error: error.message,
        success: null
      });
    }

    res.render("retailer-register", {
      error: null,
      success: data.session
        ? "Registration सफल!"
        : "Registration सफल! Email confirmation पूरा करने के बाद Login करें।"
    });
  } catch (err) {
    res.status(500).render("retailer-register", {
      error: "अभी Registration नहीं हो पाया। दोबारा कोशिश करें।",
      success: null
    });
  }
});

// Retailer Login
app.get("/retailer/login", (req, res) => {
  if (req.session.user && req.session.user.role === "retailer") {
    return res.redirect("/retailer/dashboard");
  }
  res.render("retailer-login", { error: null });
});

app.post("/retailer/login", async (req, res) => {
  const login = (req.body.login || "").trim();
  const password = req.body.password || "";

  try {
    let email = login;

    if (!login.includes("@")) {
      const mobile = login.replace(/\D/g, "");

      if (!/^[0-9]{10}$/.test(mobile)) {
        return res.status(400).render("retailer-login", {
          error: "सही 10 अंकों का मोबाइल नंबर डालें।"
        });
      }

      const { data: found, error: lookupError } = await supabaseAdmin
        .from("profiles")
        .select("id,mobile,status")
        .eq("mobile", mobile)
        .maybeSingle();

      if (lookupError || !found) {
        return res.status(401).render("retailer-login", {
          error: "इस मोबाइल नंबर से Retailer अकाउंट नहीं मिला।"
        });
      }

      if (found.status === "rejected") {
        return res.status(403).render("retailer-login", {
          error: "आपका आवेदन Reject है। Admin से संपर्क करें।"
        });
      }

      const { data: userData, error: userError } =
        await supabaseAdmin.auth.admin.getUserById(found.id);

      if (userError || !userData.user || !userData.user.email) {
        return res.status(401).render("retailer-login", {
          error: "अकाउंट की Email नहीं मिल पाई।"
        });
      }

      email = userData.user.email;
    }

    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password
    });

    if (error || !data.session) {
      return res.status(401).render("retailer-login", {
        error: "Password गलत है या Email की पुष्टि बाकी है।"
      });
    }

    const { data: profile, error: profileError } = await supabaseAdmin
      .from("profiles")
      .select("id,status")
      .eq("id", data.user.id)
      .maybeSingle();

    console.log("PROFILE CHECK:", profileError, profile);
    if (profileError || !profile || false) {
      return res.status(403).render("retailer-login", {
        error: "यह Retailer अकाउंट नहीं है।"
      });
    }

    if (profile.status === "rejected") {
      return res.status(403).render("retailer-login", {
        error: "आपका आवेदन Reject है। Admin से संपर्क करें।"
      });
    }

    req.session.user = {
      id: data.user.id,
      email: data.user.email,
      accessToken: data.session.access_token,
      role: "retailer"
    };

    res.redirect("/retailer/dashboard");
  } catch (err) {
    console.error("Retailer login error:", err.message);
    res.status(500).render("retailer-login", {
      error: "Login में समस्या आई। Termux का error जाँचें।"
    });
  }
});



// Retailer Forgot Password
app.get("/retailer/forgot-password", (req, res) => {
  res.render("forgot-password", { error: null, success: null });
});

app.post("/retailer/forgot-password", async (req, res) => {
  const email = (req.body.email || "").trim().toLowerCase();

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).render("forgot-password", {
      error: "कृपया सही Email ID लिखें।",
      success: null
    });
  }

  try {
    const redirectTo = `${req.protocol}://${req.get("host")}/retailer/reset-password`;

    const { error } = await supabase.auth.resetPasswordForEmail(email, {
      redirectTo
    });

    if (error) {
      console.error("PASSWORD RESET EMAIL ERROR:", error.message);
    }

    return res.render("forgot-password", {
      error: null,
      success: "यदि इस Email ID पर अकाउंट है, तो Password Reset Link भेज दिया गया है। अपना Inbox और Spam Folder जाँचें।"
    });
  } catch (err) {
    console.error("FORGOT PASSWORD ERROR:", err.message);
    return res.status(500).render("forgot-password", {
      error: "अभी ईमेल नहीं भेजा जा सका। थोड़ी देर बाद कोशिश करें।",
      success: null
    });
  }
});

// Retailer Reset Password Page
app.get("/retailer/reset-password", (req, res) => {
  res.render("reset-password", {
    supabaseUrl: process.env.SUPABASE_URL,
    supabaseAnonKey: process.env.SUPABASE_ANON_KEY
  });
});

// Retailer Add Money Request with Payment Screenshot
app.post(
  "/retailer/wallet/request",
  (req, res, next) => {
    if (!req.session.user || req.session.user.role !== "retailer") {
      return res.redirect("/retailer/login");
    }
    paymentProofUpload.single("payment_screenshot")(req, res, (err) => {
      if (err) {
        console.error("PAYMENT SCREENSHOT ERROR:", err.message);
        return res.redirect("/retailer/dashboard?wallet=upload-error");
      }
      next();
    });
  },
  async (req, res) => {
    const amount = Number(req.body.amount);
        const file = req.file;

    if (!Number.isFinite(amount) || amount < 1 || amount > 100000 || !file) {
      return res.redirect("/retailer/dashboard?wallet=invalid");
    }

    let uploadedPath = null;

    try {
      const retailerId = req.session.user.id;
      const extension = {
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp"
      }[file.mimetype];

      if (!extension) {
        return res.redirect("/retailer/dashboard?wallet=upload-error");
      }

      uploadedPath = `${retailerId}/payment-proofs/${crypto.randomUUID()}${extension}`;

      const { error: storageError } = await supabaseAdmin.storage
        .from("service-documents")
        .upload(uploadedPath, file.buffer, {
          contentType: file.mimetype,
          upsert: false
        });

      if (storageError) throw storageError;

      const userClient = getUserClient(req);
      const { error } = await userClient
        .from("wallet_transactions")
        .insert({
          retailer_id: retailerId,
          amount,
          type: "add_money",
          status: "pending",
          payment_method: "Paytm QR",
          reference: "Paytm QR Payment",
          payment_proof_path: uploadedPath
        });

      if (error) throw error;

      return res.redirect("/retailer/dashboard?wallet=success");
    } catch (err) {
      console.error("WALLET REQUEST ERROR:", err);
      if (uploadedPath) {
        await supabaseAdmin.storage.from("service-documents").remove([uploadedPath]);
      }
      return res.redirect("/retailer/dashboard?wallet=error");
    }
  }
);


// Admin: View Wallet Payment Screenshot
app.get("/admin/wallet/:id/payment-proof", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  try {
    const { data: tx, error } = await supabaseAdmin
      .from("wallet_transactions")
      .select("payment_proof_path,type")
      .eq("id", req.params.id)
      .single();

    if (error || !tx || tx.type !== "add_money" || !tx.payment_proof_path) {
      return res.status(404).send("Payment Screenshot नहीं मिला।");
    }

    const { data, error: urlError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(tx.payment_proof_path, 60);

    if (urlError || !data?.signedUrl) {
      return res.status(500).send("Screenshot खोलने में समस्या हुई।");
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("PAYMENT PROOF VIEW ERROR:", err);
    return res.status(500).send("Server Error");
  }
});

// Retailer Service Order - Service Specific Forms
app.post(
  "/retailer/services/:id/order",
  (req, res, next) => {
    upload.array("documents", 6)(req, res, (err) => {
      if (err) {
        console.error("DOCUMENT UPLOAD ERROR:", err.message);
        return res.redirect("/retailer/dashboard?order=upload-error");
      }
      next();
    });
  },
  async (req, res) => {
    if (!req.session.user || req.session.user.role !== "retailer") {
      return res.redirect("/retailer/login");
    }

    const files = req.files || [];
    const uploadedPaths = [];

    try {
      const { data: service, error: serviceError } = await supabaseAdmin
        .from("services")
        .select("id,name,is_active")
        .eq("id", req.params.id)
        .maybeSingle();

      if (serviceError || !service || !service.is_active) {
        return res.redirect("/retailer/dashboard?order=service-error");
      }

      let customerName = (req.body.customer_name || "").trim();
      let customerMobile = (req.body.customer_mobile || "").trim();
      let customerDetails = (req.body.customer_details || "").trim();

      if (service.name === "Learning Licence Exam") {
        const applicationNumber = (req.body.application_number || "").trim();
        const dob = (req.body.date_of_birth || "").trim();
        const learningState = (req.body.learning_state || "").trim();
        const extraDetails = (req.body.customer_details || "").trim();
        const dobParts = dob.split("-").map(Number);
        const dobDate = new Date(Date.UTC(dobParts[0], dobParts[1] - 1, dobParts[2]));
        const validDob =
          /^\d{4}-\d{2}-\d{2}$/.test(dob) &&
          dobParts.length === 3 &&
          dobDate.getUTCFullYear() === dobParts[0] &&
          dobDate.getUTCMonth() === dobParts[1] - 1 &&
          dobDate.getUTCDate() === dobParts[2] &&
          dob <= new Date().toISOString().slice(0, 10);

        if (
          !/^[A-Za-z0-9/-]{1,50}$/.test(applicationNumber) ||
          !validDob ||
          !learningState ||
          learningState.length > 60 ||
          extraDetails.length > 2000 ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Application Number: " + applicationNumber +
          "\nDate of Birth: " + dob +
          "\nState: " + learningState +
          "\nCustomer consent: Yes" +
          (extraDetails ? "\nAdditional Information: " + extraDetails : "");
      } else if (service.name === "Ayushman Card Approval") {
        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          files.length !== 2 ||
          files.some(file => !["image/jpeg", "image/png", "image/webp"].includes(file.mimetype))
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerDetails = "Expected processing time: 10 minutes to 1 hour";
      } else if (service.name === "Ayushman Card Delete") {
        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          files.length !== 2 ||
          files.some(file => !["image/jpeg", "image/png", "image/webp"].includes(file.mimetype))
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerDetails = "Ayushman Card deletion request. Subject to beneficiary consent and authorized government process.";
      } else if (service.name.includes("PAN Card New Apply Without OTP")) {
        const fatherName = (req.body.father_name || "").trim();
        const dob = (req.body.date_of_birth || "").trim();
        const extraDetails = (req.body.customer_details || "").trim();

        const dobParts = dob.split("-").map(Number);
        const dobDate = new Date(Date.UTC(dobParts[0], dobParts[1] - 1, dobParts[2]));
        const validDob =
          /^\d{4}-\d{2}-\d{2}$/.test(dob) &&
          dobParts.length === 3 &&
          dobDate.getUTCFullYear() === dobParts[0] &&
          dobDate.getUTCMonth() === dobParts[1] - 1 &&
          dobDate.getUTCDate() === dobParts[2] &&
          dob <= new Date().toISOString().slice(0, 10);

        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          !fatherName ||
          fatherName.length > 100 ||
          !validDob ||
          files.length !== 5 ||
          files.slice(0, 3).some(f =>
            !["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(f.mimetype)
          ) ||
          files.slice(3, 5).some(f =>
            !["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(f.mimetype)
          )
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerDetails =
          "Father Name: " + fatherName +
          "\nDate of Birth: " + dob +
          (extraDetails ? "\nOther Details: " + extraDetails : "");

      } else if (
        service.name === "Aadhaar Assistance - Madhya Pradesh" ||
        service.name === "Aadhaar Assistance - Other States"
      ) {
        const aadhaarState = service.name === "Aadhaar Assistance - Madhya Pradesh"
          ? "Madhya Pradesh"
          : (req.body.aadhaar_state || "").trim();

        if (
          !customerName ||
          customerName.length > 100 ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          !aadhaarState ||
          aadhaarState.length > 60 ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerDetails =
          "Service Region: " + aadhaarState +
          "\nCustomer consent: Yes" +
          (customerDetails ? "\nOther Details: " + customerDetails.slice(0, 1000) : "");

      } else if (service.name === "RC PDF Download") {
        const vehicleNumber = (req.body.vehicle_number || "").replace(/[\s-]/g, "").toUpperCase();
        const chipType = (req.body.chip_type || "").trim();
        const validVehicleNumber = /^(?:[A-Z]{2}[0-9]{1,2}[A-Z]{0,3}[0-9]{1,4}|[0-9]{2}BH[0-9]{4})$/.test(vehicleNumber);
        if (!validVehicleNumber || chipType !== "smart_card" || files.length !== 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerName = "";
        customerMobile = "";
        customerDetails = "Vehicle Number: " + vehicleNumber + "\\nChip Type: Chip (Smart Card)";

      } else if (service.name === "Voter ID PDF Download") {
        const epic = (req.body.epic_number || "").trim();

        if (!/^[A-Za-z0-9/]{1,30}$/.test(epic) || files.length > 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails = "EPIC Number: " + epic;

      } else if (service.name === "Voter ID Mobile Number Link") {
        const epic = (req.body.epic_number || "").trim();
        const newMobile = (req.body.new_mobile_number || "").trim();

        if (
          !/^[A-Za-z0-9/]{1,30}$/.test(epic) ||
          !/^[0-9]{10}$/.test(newMobile) ||
          files.length > 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = newMobile;
        customerDetails = "EPIC Number: " + epic;

      } else if (service.name === "E-Shram PDF Download") {
        const aadhaar = (req.body.eshram_aadhaar || "").trim();
        const dob = (req.body.eshram_dob || "").trim();
        const match = dob.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
        let validDob = false;
        if (match) {
          const day = Number(match[1]);
          const month = Number(match[2]);
          const year = Number(match[3]);
          const date = new Date(Date.UTC(year, month - 1, day));
          validDob =
            date.getUTCFullYear() === year &&
            date.getUTCMonth() === month - 1 &&
            date.getUTCDate() === day &&
            date <= new Date();
        }
        if (!/^[0-9]{12}$/.test(aadhaar) || !validDob || files.length !== 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerName = "";
        customerMobile = "";
        customerDetails = "Aadhaar Number: " + aadhaar + "\nDate of Birth: " + dob;
      } else if (service.name === "E-Shram Mobile Update") {
        const aadhaar = (req.body.eshram_mobile_aadhaar || "").trim();
        const dob = (req.body.eshram_mobile_dob || "").trim();
        const newMobile = (req.body.eshram_new_mobile || "").trim();
        const match = dob.match(/^(\d{2})-(\d{2})-(\d{4})$/);
        let validDob = false;
        if (match) {
          const day = Number(match[1]);
          const month = Number(match[2]);
          const year = Number(match[3]);
          const date = new Date(Date.UTC(year, month - 1, day));
          validDob = date.getUTCFullYear() === year &&
            date.getUTCMonth() === month - 1 &&
            date.getUTCDate() === day &&
            date <= new Date();
        }
        if (!/^[0-9]{12}$/.test(aadhaar) || !validDob ||
            !/^[0-9]{10}$/.test(newMobile) || files.length !== 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerName = "";
        customerMobile = newMobile;
        customerDetails = "Aadhaar Number: " + aadhaar +
          "\nDate of Birth: " + dob +
          "\nNew Mobile Number: " + newMobile;
      } else if (["विवाह पंजीयन", "Single Married Vivah Panjiyan", "Dual Married Vivah Panjiyan"].includes(service.name)) {
        const husbandName = (req.body.husband_name || "").trim();
        const husbandMemberId = (req.body.husband_member_id || "").trim();
        const husbandDob = (req.body.husband_dob || "").trim();
        const wifeName = (req.body.wife_name || "").trim();
        const wifeMemberId = (req.body.wife_member_id || "").trim();
        const wifeDob = (req.body.wife_dob || "").trim();

        const validDate = (value) => {
          if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
          const date = new Date(value + "T00:00:00Z");
          return !Number.isNaN(date.getTime()) &&
            date.toISOString().slice(0, 10) === value &&
            value <= new Date().toISOString().slice(0, 10);
        };

        const ageOnToday = (value) => {
          const dob = new Date(value + "T00:00:00Z");
          const today = new Date();
          let age = today.getUTCFullYear() - dob.getUTCFullYear();
          if (
            today.getUTCMonth() < dob.getUTCMonth() ||
            (today.getUTCMonth() === dob.getUTCMonth() &&
             today.getUTCDate() < dob.getUTCDate())
          ) age--;
          return age;
        };

        if (
          !husbandName || husbandName.length > 100 ||
          !husbandMemberId || husbandMemberId.length > 50 ||
          !validDate(husbandDob) || ageOnToday(husbandDob) < 21 ||
          !wifeName || wifeName.length > 100 ||
          !wifeMemberId || wifeMemberId.length > 50 ||
          !validDate(wifeDob) || ageOnToday(wifeDob) < 18 ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          req.body.customer_consent !== "yes" ||
          (service.name === "Single Married Vivah Panjiyan" &&
            !["husband", "wife"].includes((req.body.previous_marriage_person || "").trim())) ||
          files.length > 2 || (service.name !== "विवाह पंजीयन" && files.length !== 2)
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = husbandName;
        customerDetails =
          "Husband Name: " + husbandName +
          "\nHusband Member ID: " + husbandMemberId +
          "\nHusband DOB: " + husbandDob +
          "\nWife Name: " + wifeName +
          "\nWife Member ID: " + wifeMemberId +
          "\nWife DOB: " + wifeDob +
          "\nCustomer consent: Yes" +
          (service.name === "Single Married Vivah Panjiyan"
            ? "\nPrevious marriage: " + (req.body.previous_marriage_person === "husband" ? "Husband" : "Wife")
            : service.name === "Dual Married Vivah Panjiyan"
              ? "\nPrevious marriage: Both husband and wife"
              : "");

      } else {
        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          files.length === 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
      }

      const retailerId = req.session.user.id;
      const documents = [];
      const panDocumentLabels = [
        "Aadhaar Card Front",
        "Aadhaar Card Back",
        "Date of Birth Proof",
        "Passport Size Photo",
        "Signature"
      ];

      for (const [fileIndex, file] of files.entries()) {
        const extension = {
          "image/jpeg": ".jpg",
          "image/png": ".png",
          "image/webp": ".webp",
          "application/pdf": ".pdf"
        }[file.mimetype];

        if (!extension) {
          throw new Error("Unsupported document type");
        }

        const path = `${retailerId}/${crypto.randomUUID()}${extension}`;

        const { error: storageError } = await supabaseAdmin.storage
          .from("service-documents")
          .upload(path, file.buffer, {
            contentType: file.mimetype,
            upsert: false
          });

        if (storageError) throw storageError;

        uploadedPaths.push(path);
        documents.push({
          path,
          name: service.name === "Ayushman Card Approval"
            ? `${fileIndex === 0 ? "Pending Ayushman Status Screenshot" : "Aadhaar Card Photo"} - ${file.originalname}`
            : service.name === "Ayushman Card Delete"
              ? `${fileIndex === 0 ? "Active Ayushman Card Screenshot" : "Aadhaar Card Photo"} - ${file.originalname}`
            : ["विवाह पंजीयन", "Single Married Vivah Panjiyan", "Dual Married Vivah Panjiyan"].includes(service.name)
            ? `${fileIndex === 0 ? "Husband KYC" : "Wife KYC"} - ${file.originalname}`
            : service.name.includes("PAN Card New Apply Without OTP")
              ? `${panDocumentLabels[fileIndex] || "PAN Document"} - ${file.originalname}`
              : file.originalname,
          type: file.mimetype
        });
      }

      const userClient = getUserClient(req);

      const { error } = await userClient.rpc("place_service_order", {
        p_service_id: req.params.id,
        p_customer_name: customerName || null,
        p_customer_mobile: customerMobile || null,
        p_customer_details: customerDetails,
        p_documents: documents
      });

      if (error) {
        console.error("SERVICE ORDER ERROR:", error);
        if (uploadedPaths.length) {
          await supabaseAdmin.storage.from("service-documents").remove(uploadedPaths);
        }
        return res.redirect("/retailer/dashboard?order=error");
      }

      return res.redirect("/retailer/dashboard?order=success");
    } catch (err) {
      console.error("SERVICE ORDER ERROR:", err);
      if (uploadedPaths.length) {
        await supabaseAdmin.storage.from("service-documents").remove(uploadedPaths);
      }
      return res.redirect("/retailer/dashboard?order=error");
    }
  }
);

// Retailer Dashboard
app.get("/retailer/dashboard", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.redirect("/retailer/login");
  }

  try {
    const userClient = getUserClient(req);

    const { data: retailer, error } = await userClient
      .from("profiles")
      .select("full_name,mobile,shop_name,address,status,retailer_id,wallet_balance,email")
      .eq("id", req.session.user.id)
      .single();

    if (error || !retailer) {
      return res.status(500).send("आपकी जानकारी लोड नहीं हो पाई।");
    }

    const { data: transactions, error: txError } = await userClient
      .from("wallet_transactions")
      .select("id,amount,type,payment_method,reference,status,admin_note,created_at,processed_at")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false })
      .limit(20);

    if (txError) {
      console.error("WALLET HISTORY ERROR:", txError);
    }

    const { data: services, error: servicesError } = await userClient
      .from("services")
      .select("id,name,description,price")
      .eq("is_active", true)
      .order("name");

    if (servicesError) {
      console.error("SERVICES LOAD ERROR:", servicesError);
    }

    const { data: orders, error: ordersError } = await userClient
      .from("service_orders")
      .select("id,service_name,amount,status,admin_note,created_at,service_result_text,result_file_path,result_file_name,result_files")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false });

    if (ordersError) {
      console.error("SERVICE ORDERS LOAD ERROR:", ordersError);
    }

    retailer.email = retailer.email || req.session.user.email || null;
    res.render("retailer-dashboard", {
      retailer,
      transactions: transactions || [],
      services: services || [],
      orders: orders || [],
      walletMessage: req.query.wallet || "",
      orderMessage: req.query.order || ""
    });
  } catch (err) {
    res.status(500).send("Dashboard खोलने में समस्या हुई।");
  }
});

// Retailer Service Orders Page with Tracking History
app.get("/retailer/service-orders", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.redirect("/retailer/login");
  }

  try {
    const userClient = getUserClient(req);
    const { data: orders, error } = await userClient
      .from("service_orders")
      .select("id,tracking_id,updated_at,service_name,amount,status,admin_note,created_at,service_result_text,result_file_path,result_file_name,result_files")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false });

    if (error) throw error;

    const orderIds = (orders || []).map(order => order.id);
    let history = [];

    if (orderIds.length) {
      const { data: historyRows, error: historyError } = await userClient
        .from("service_order_history")
        .select("order_id,old_status,new_status,admin_note,created_at")
        .in("order_id", orderIds)
        .order("created_at", { ascending: true });

      if (historyError) throw historyError;
      history = historyRows || [];
    }

    const ordersWithHistory = (orders || []).map(order => ({
      ...order,
      history: history.filter(item => item.order_id === order.id)
    }));

    res.render("retailer-service-orders", { orders: ordersWithHistory });
  } catch (err) {
    console.error("RETAILER ORDERS PAGE ERROR:", err);
    res.status(500).send("Service Orders खोलने में समस्या हुई।");
  }
});

// Refresh only the retailer's order list with tracking history
app.get("/retailer/service-orders/refresh", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.status(401).send("कृपया दोबारा Login करें।");
  }

  try {
    const userClient = getUserClient(req);
    const { data: orders, error } = await userClient
      .from("service_orders")
      .select("id,tracking_id,updated_at,service_name,amount,status,admin_note,created_at,service_result_text,result_file_path,result_file_name,result_files")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false });

    if (error) throw error;

    const orderIds = (orders || []).map(order => order.id);
    let history = [];

    if (orderIds.length) {
      const { data: historyRows, error: historyError } = await userClient
        .from("service_order_history")
        .select("order_id,old_status,new_status,admin_note,created_at")
        .in("order_id", orderIds)
        .order("created_at", { ascending: true });

      if (historyError) throw historyError;
      history = historyRows || [];
    }

    const ordersWithHistory = (orders || []).map(order => ({
      ...order,
      history: history.filter(item => item.order_id === order.id)
    }));

    res.render("partials/retailer-service-orders-list", { orders: ordersWithHistory });
  } catch (err) {
    console.error("RETAILER ORDERS REFRESH ERROR:", err);
    res.status(500).send("Orders refresh में समस्या हुई।");
  }
});

app.post("/retailer/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/retailer/login");
  });
});

// Admin Login
app.get("/admin/login", (req, res) => {
  if (req.session.user && req.session.user.role === "admin") {
    return res.redirect("/admin");
  }
  res.render("admin-login", { error: null });
});

app.post("/admin/login", async (req, res) => {
  const { email, password } = req.body;

  try {
    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password
    });

    if (error || !data.session) {
      return res.status(401).render("admin-login", {
        error: "Email या Password गलत है।"
      });
    }

    const userClient = createClient(
      process.env.SUPABASE_URL,
      process.env.SUPABASE_ANON_KEY,
      {
        global: {
          headers: {
            Authorization: `Bearer ${data.session.access_token}`
          }
        }
      }
    );

    const { data: profile, error: profileError } = await userClient
      .from("profiles")
      .select("role,status")
      .eq("id", data.user.id)
      .single();

    if (profileError || !profile || profile.role !== "admin" || profile.status !== "approved") {
      return res.status(403).render("admin-login", {
        error: "इस अकाउंट को Admin की अनुमति नहीं है।"
      });
    }

    req.session.user = {
      id: data.user.id,
      email: data.user.email,
      accessToken: data.session.access_token,
      role: "admin"
    };

    res.redirect("/admin");
  } catch (err) {
    res.status(500).render("admin-login", {
      error: "अभी Login नहीं हो पाया। दोबारा कोशिश करें।"
    });
  }
});

// Secure Service Order Document Access
app.get("/service-orders/:orderId/documents/:index", async (req, res) => {
  if (!req.session.user ||
      !["admin", "retailer"].includes(req.session.user.role)) {
    return res.redirect("/retailer/login");
  }

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("retailer_id,document_paths")
      .eq("id", req.params.orderId)
      .single();

    if (error || !order) {
      return res.status(404).send("Order नहीं मिला।");
    }

    if (
      req.session.user.role === "retailer" &&
      order.retailer_id !== req.session.user.id
    ) {
      return res.status(403).send("आपको इस दस्तावेज़ की अनुमति नहीं है।");
    }

    const index = Number(req.params.index);
    const documents = Array.isArray(order.document_paths)
      ? order.document_paths
      : [];

    if (!Number.isInteger(index) || index < 0 || index >= documents.length) {
      return res.status(404).send("दस्तावेज़ नहीं मिला।");
    }

    const document = documents[index];

    if (!document || typeof document.path !== "string") {
      return res.status(404).send("दस्तावेज़ का रिकॉर्ड गलत है।");
    }

    const { data, error: signedError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(document.path, 60);

    if (signedError || !data) {
      throw signedError || new Error("Signed URL नहीं बन पाया।");
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("DOCUMENT ACCESS ERROR:", err);
    return res.status(500).send("दस्तावेज़ अभी नहीं खुल पाया।");
  }
});


// Admin: Save Multiple Service Order Results
app.post("/admin/service-orders/:id/result", upload.array("result_files", 6), async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") return res.redirect("/admin/login");

  const uploadedPaths = [];

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("id,retailer_id,result_files,result_file_path,result_file_name")
      .eq("id", req.params.id)
      .single();

    if (error || !order) throw error || new Error("Order नहीं मिला।");

    const resultText = String(req.body.result_text || "").trim();
    const files = Array.isArray(order.result_files) ? [...order.result_files] : [];

    if (order.result_file_path && !files.some(f => f.path === order.result_file_path)) {
      files.push({
        path: order.result_file_path,
        name: order.result_file_name || "पुरानी Result File"
      });
    }

    for (const file of (req.files || [])) {
      const extension = {
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
        "application/pdf": ".pdf"
      }[file.mimetype];

      if (!extension) throw new Error("गलत फाइल प्रकार।");

      const path = `${order.retailer_id}/results/${crypto.randomUUID()}${extension}`;

      const { error: storageError } = await supabaseAdmin.storage
        .from("service-documents")
        .upload(path, file.buffer, { contentType: file.mimetype, upsert: false });

      if (storageError) throw storageError;

      uploadedPaths.push(path);
      files.push({ path, name: file.originalname, downloaded_at: null });
    }

    if (files.length > 6) throw new Error("एक Order में अधिकतम 6 Result Files रख सकते हैं।");

    const resultUpdate = {
      service_result_text: resultText,
      result_files: files
    };

    if ((req.files || []).length > 0) {
      resultUpdate.first_downloaded_at = null;
    }

    const { error: updateError } = await supabaseAdmin
      .from("service_orders")
      .update(resultUpdate)
      .eq("id", req.params.id);

    if (updateError) throw updateError;

    return res.redirect("/admin/service-orders?order=result-saved");
  } catch (err) {
    if (uploadedPaths.length) {
      await supabaseAdmin.storage.from("service-documents").remove(uploadedPaths);
    }
    console.error("SERVICE RESULT SAVE ERROR:", err);
    return res.status(400).send("Result सेव नहीं हुआ: " + err.message);
  }
});

// Secure Multiple Result File Access
app.get("/service-orders/:orderId/result/:fileIndex", async (req, res) => {
  if (!req.session.user || !["admin", "retailer"].includes(req.session.user.role)) {
    return res.redirect("/retailer/login");
  }

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("retailer_id,result_files,result_file_path,result_file_name")
      .eq("id", req.params.orderId)
      .single();

    if (error || !order) return res.status(404).send("Order नहीं मिला।");

    if (req.session.user.role === "retailer" && order.retailer_id !== req.session.user.id) {
      return res.status(403).send("आपको इस Result की अनुमति नहीं है।");
    }

    let files = Array.isArray(order.result_files) ? [...order.result_files] : [];
    if (
      order.result_file_path &&
      !files.some(file => file && file.path === order.result_file_path)
    ) {
      files.push({
        path: order.result_file_path,
        name: order.result_file_name || "Result File"
      });
    }

    const index = Number(req.params.fileIndex);
    if (!Number.isInteger(index) || index < 0 || index >= files.length) {
      return res.status(404).send("Result फाइल उपलब्ध नहीं है।");
    }

    const { data, error: signedError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(files[index].path, 60);

    if (signedError || !data) { console.error("RESULT FILE UNAVAILABLE:", signedError); return res.status(404).send("यह Result फाइल अब उपलब्ध नहीं है। कृपया Admin से संपर्क करें।"); }

    if (req.session.user.role === "retailer") {
      const selectedFile = files[index];

      if (!selectedFile.downloaded_at) {
        const updatedFiles = [...files];
        updatedFiles[index] = {
          ...selectedFile,
          downloaded_at: new Date().toISOString()
        };

        const { error: timeError } = await supabaseAdmin
          .from("service_orders")
          .update({ result_files: updatedFiles })
          .eq("id", req.params.orderId);

        if (timeError) throw timeError;
      }
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("SERVICE RESULT ACCESS ERROR:", err);
    return res.status(500).send("Result फाइल अभी नहीं खुल पाई।");
  }
});

// Legacy single Result File Access
app.get("/service-orders/:orderId/result", async (req, res) => {
  if (!req.session.user || !["admin", "retailer"].includes(req.session.user.role)) {
    return res.redirect("/retailer/login");
  }

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("retailer_id,result_file_path,result_file_name,result_files,first_downloaded_at")
      .eq("id", req.params.orderId)
      .single();

    if (error || !order || !order.result_file_path) {
      return res.status(404).send("Result फाइल उपलब्ध नहीं है।");
    }

    if (req.session.user.role === "retailer" && order.retailer_id !== req.session.user.id) {
      return res.status(403).send("आपको इस Result की अनुमति नहीं है।");
    }

    const { data, error: signedError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(order.result_file_path, 60);

    if (signedError || !data) { console.error("RESULT FILE UNAVAILABLE:", signedError); return res.status(404).send("यह Result फाइल अब उपलब्ध नहीं है। कृपया Admin से संपर्क करें।"); }

    if (req.session.user.role === "retailer") {
      const downloadedAt = new Date().toISOString();
      const updatedFiles = Array.isArray(order.result_files)
        ? [...order.result_files]
        : [];

      let fileIndex = updatedFiles.findIndex(
        file => file && file.path === order.result_file_path
      );

      if (fileIndex === -1) {
        updatedFiles.push({
          path: order.result_file_path,
          name: order.result_file_name || "Result File",
          downloaded_at: downloadedAt
        });
      } else if (!updatedFiles[fileIndex].downloaded_at) {
        updatedFiles[fileIndex] = {
          ...updatedFiles[fileIndex],
          downloaded_at: downloadedAt
        };
      }

      const firstDownloadedAt =
        order.first_downloaded_at ||
        (fileIndex !== -1 && updatedFiles[fileIndex].downloaded_at) ||
        downloadedAt;

      const { error: timeError } = await supabaseAdmin
        .from("service_orders")
        .update({
          result_files: updatedFiles,
          first_downloaded_at: firstDownloadedAt
        })
        .eq("id", req.params.orderId);

      if (timeError) throw timeError;
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("SERVICE RESULT ACCESS ERROR:", err);
    return res.status(500).send("Result फाइल अभी नहीं खुल पाई।");
  }
});

// Admin Dashboard
app.get("/admin", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  try {
    const userClient = getUserClient(req);

    const { data: retailers, error } = await userClient
      .from("profiles")
      .select("id,full_name,mobile,shop_name,address,role,status,created_at,wallet_balance")
      .eq("role", "retailer")
      .order("created_at", { ascending: false });

    if (error) throw error;

    const { data: walletRequests, error: walletError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("id,retailer_id,amount,payment_method,reference,payment_proof_path,status,created_at")
      .eq("type", "add_money")
      .order("created_at", { ascending: false });

    if (walletError) throw walletError;

    const { data: servicePurchaseTransactions, error: purchaseError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("amount")
      .eq("type", "service_purchase")
      .eq("status", "approved");

    if (purchaseError) throw purchaseError;

    const retailerIds = [...new Set((walletRequests || []).map(tx => tx.retailer_id))];
    let walletProfiles = [];

    if (retailerIds.length > 0) {
      const { data, error: profileError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", retailerIds);

      if (profileError) throw profileError;
      walletProfiles = data || [];
    }

    const profileMap = Object.fromEntries(
      walletProfiles.map(profile => [profile.id, profile])
    );

    const requestsWithRetailers = (walletRequests || []).map(tx => ({
      ...tx,
      retailer: profileMap[tx.retailer_id] || null
    }));

    const { data: services, error: servicesError } = await supabaseAdmin
      .from("services")
      .select("id,name,description,price,is_active,created_at")
      .order("created_at", { ascending: false });

    if (servicesError) throw servicesError;

    const { data: serviceOrders, error: ordersError } = await supabaseAdmin
      .from("service_orders")
      .select("id,tracking_id,updated_at,retailer_id,service_id,service_name,amount,status,admin_note,created_at,customer_name,customer_mobile,customer_details,document_paths,service_result_text,result_file_path,result_file_name,result_files,first_downloaded_at")
      .order("created_at", { ascending: false });

    if (ordersError) throw ordersError;

    const { data: refundTransactions, error: refundError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("amount")
      .eq("type", "service_refund")
      .eq("status", "approved");

    if (refundError) throw refundError;

    const orderRetailerIds = [...new Set((serviceOrders || []).map(order => order.retailer_id))];
    let orderProfiles = [];

    if (orderRetailerIds.length > 0) {
      const { data, error: orderProfilesError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", orderRetailerIds);

      if (orderProfilesError) throw orderProfilesError;
      orderProfiles = data || [];
    }

    const orderProfileMap = Object.fromEntries(
      orderProfiles.map(profile => [profile.id, profile])
    );

    const ordersWithRetailers = (serviceOrders || []).map(order => ({
      ...order,
      retailer: orderProfileMap[order.retailer_id] || null
    }));

    const isAadhaarOrder = order =>
      order.service_name === "Aadhaar Assistance - Madhya Pradesh" ||
      order.service_name === "Aadhaar Assistance - Other States";

    const aadhaarRequests = ordersWithRetailers.filter(isAadhaarOrder);
    const otherServiceOrders = ordersWithRetailers.filter(order => !isAadhaarOrder(order));

    res.render("admin-dashboard", {
      email: req.session.user.email,
      retailers: retailers || [],
      walletRequests: requestsWithRetailers,
      servicePurchaseTransactions: servicePurchaseTransactions || [],
      services: services || [],
      serviceOrders: otherServiceOrders,
      aadhaarRequests,
      refundTransactions: refundTransactions || [],
      message: req.query.updated || null
    });
  } catch (err) {
    console.error("ADMIN DASHBOARD ERROR:", err);
    res.status(500).send("Admin Dashboard जानकारी लोड नहीं हो पाई।");
  }
});

// Separate Admin Retailer Service Orders Page
app.get("/admin/service-orders", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  try {
    const { data: serviceOrders, error } = await supabaseAdmin
      .from("service_orders")
      .select("id,tracking_id,updated_at,retailer_id,service_id,service_name,amount,status,admin_note,created_at,customer_name,customer_mobile,customer_details,document_paths,service_result_text,result_file_path,result_file_name,result_files,first_downloaded_at")
      .order("created_at", { ascending: false });

    if (error) throw error;

    const orderRetailerIds = [...new Set((serviceOrders || []).map(order => order.retailer_id))];
    let orderProfiles = [];

    if (orderRetailerIds.length > 0) {
      const { data, error: profileError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", orderRetailerIds);

      if (profileError) throw profileError;
      orderProfiles = data || [];
    }

    const profileMap = Object.fromEntries(orderProfiles.map(profile => [profile.id, profile]));
    const isAadhaarOrder = order =>
      order.service_name === "Aadhaar Assistance - Madhya Pradesh" ||
      order.service_name === "Aadhaar Assistance - Other States";

    const ordersWithRetailers = (serviceOrders || [])
      .filter(order => !isAadhaarOrder(order))
      .map(order => ({
        ...order,
        retailer: profileMap[order.retailer_id] || null
      }));

    res.render("admin-service-orders", {
      serviceOrders: ordersWithRetailers
    });
  } catch (err) {
    console.error("ADMIN SERVICE ORDERS ERROR:", err);
    res.status(500).send("Service Orders जानकारी लोड नहीं हो पाई।");
  }
});

// Separate Retailer Management Page
app.get("/admin/retailers", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  try {
    const userClient = getUserClient(req);

    const { data: retailers, error } = await userClient
      .from("profiles")
      .select("id,retailer_id,full_name,mobile,shop_name,address,status,created_at,wallet_balance")
      .eq("role", "retailer")
      .order("created_at", { ascending: false });

    if (error) throw error;

    res.render("admin-retailers", {
      retailers: retailers || [],
      message: req.query.updated || null
    });
  } catch (err) {
    console.error("ADMIN RETAILERS ERROR:", err);
    res.status(500).send("Retailer Management जानकारी लोड नहीं हो पाई।");
  }
});


// Separate Wallet Management Page
app.get("/admin/wallet-requests", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  try {
    const { data: walletRequests, error: walletError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("id,retailer_id,amount,payment_method,reference,payment_proof_path,status,created_at")
      .eq("type", "add_money")
      .order("created_at", { ascending: true });

    if (walletError) throw walletError;

    const retailerIds = [...new Set((walletRequests || []).map(tx => tx.retailer_id))];
    let walletProfiles = [];

    if (retailerIds.length > 0) {
      const { data, error: profileError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", retailerIds);

      if (profileError) throw profileError;
      walletProfiles = data || [];
    }

    const profileMap = Object.fromEntries(
      walletProfiles.map(profile => [profile.id, profile])
    );

    const requestsWithRetailers = (walletRequests || []).map(tx => ({
      ...tx,
      retailer: profileMap[tx.retailer_id] || null
    }));

    res.render("admin-wallet-requests", {
      walletRequests: requestsWithRetailers,
      message: req.query.wallet || null
    });
  } catch (err) {
    console.error("ADMIN WALLET REQUESTS ERROR:", err);
    res.status(500).send("Wallet Management जानकारी लोड नहीं हो पाई।");
  }
});

// Approve / Reject Retailer
app.post("/admin/retailers/:id/status", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  const { status } = req.body;

  if (!["approved", "rejected"].includes(status)) {
    return res.status(400).send("गलत Status");
  }

  try {
    const userClient = getUserClient(req);

    const { error } = await userClient
      .from("profiles")
      .update({ status })
      .eq("id", req.params.id)
      .eq("role", "retailer");

    if (error) throw error;

    if (req.query.return === "retailers") {
      return res.redirect("/admin/retailers?updated=" + status);
    }
    return res.redirect("/admin?updated=" + status);
  } catch (err) {
    res.status(500).send("Status अपडेट नहीं हुआ।");
  }
});

// Admin Wallet Request Approval / Rejection
app.post("/admin/wallet/:id/process", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  const { status } = req.body;

  if (!["approved", "rejected"].includes(status)) {
    return res.status(400).send("गलत Wallet Status");
  }

  try {
    const userClient = getUserClient(req);

    const { data, error } = await userClient.rpc(
      "admin_process_wallet_transaction",
      {
        p_transaction_id: req.params.id,
        p_status: status
      }
    );

    if (error) throw error;

    if (req.query.return === "wallet") {
      return res.redirect("/admin/wallet-requests?wallet=" + status);
    }
    return res.redirect("/admin?wallet=" + status);
  } catch (err) {
    console.error("WALLET PROCESS ERROR:", err);
    return res.status(400).send("Wallet Request अपडेट नहीं हुई।");
  }
});

// Admin: Add New Service
app.post("/admin/services", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  const name = String(req.body.name || "").trim();
  const description = String(req.body.description || "").trim();
  const price = Number(req.body.price);

  if (!name || !Number.isFinite(price) || price <= 0 || price > 1000000) {
    return res.redirect("/admin?service=invalid");
  }

  try {
    const { error } = await supabaseAdmin.from("services").insert({
      name, description, price, is_active: true
    });

    if (error) throw error;
    return res.redirect("/admin?service=added");
  } catch (err) {
    console.error("ADD SERVICE ERROR:", err);
    return res.status(400).send("Service नहीं जुड़ पाई।");
  }
});

// Admin: Update Service
app.post("/admin/services/:id/update", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  const name = String(req.body.name || "").trim();
  const description = String(req.body.description || "").trim();
  const price = Number(req.body.price);

  if (!name || !Number.isFinite(price) || price <= 0 || price > 1000000) {
    return res.redirect("/admin?service=invalid");
  }

  try {
    const { error } = await supabaseAdmin.from("services")
      .update({ name, description, price })
      .eq("id", req.params.id);

    if (error) throw error;
    return res.redirect("/admin?service=updated");
  } catch (err) {
    console.error("UPDATE SERVICE ERROR:", err);
    return res.status(400).send("Service अपडेट नहीं हुई।");
  }
});

// Admin: Activate / Deactivate Service
app.post("/admin/services/:id/toggle", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  const is_active = req.body.is_active === "true";

  try {
    const { error } = await supabaseAdmin.from("services")
      .update({ is_active })
      .eq("id", req.params.id);

    if (error) throw error;
    return res.redirect("/admin?service=status");
  } catch (err) {
    console.error("SERVICE STATUS ERROR:", err);
    return res.status(400).send("Service Status अपडेट नहीं हुआ।");
  }
});

// Admin: Process, Complete or Reject Service Order
app.post("/admin/service-orders/:id/status", async (req, res) => {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  const status = String(req.body.status || "");
  const admin_note = String(req.body.admin_note || "").trim();

  if (!["processing", "completed", "rejected"].includes(status)) {
    return res.status(400).send("गलत Order Status");
  }

  try {
    if (status === "rejected") {
      const userClient = getUserClient(req);

      const { error } = await userClient.rpc(
        "admin_reject_service_order",
        {
          p_order_id: req.params.id,
          p_admin_note: admin_note
        }
      );

      if (error) throw error;
    } else {
      const allowedPrevious = status === "processing"
        ? ["pending"]
        : ["pending", "processing"];

      const { data, error } = await supabaseAdmin
        .from("service_orders")
        .update({ status, admin_note })
        .eq("id", req.params.id)
        .in("status", allowedPrevious)
        .select("id")
        .maybeSingle();

      if (error) throw error;
      if (!data) throw new Error("Order पहले ही Process हो चुका है।");
    }

    return res.redirect("/admin/service-orders?order=updated");
  } catch (err) {
    console.error("UPDATE SERVICE ORDER ERROR:", err);
    return res.status(400).send("Order अपडेट नहीं हुआ: " + err.message);
  }
});

app.post("/admin/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/admin/login");
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("Sahil Portal Running on port " + PORT);
});
