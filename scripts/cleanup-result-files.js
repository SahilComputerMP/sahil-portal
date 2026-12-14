require("dotenv").config();

const { createClient } = require("@supabase/supabase-js");

const supabaseUrl = process.env.SUPABASE_URL;
const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !serviceRoleKey) {
  console.error("ERROR: Supabase environment variables missing.");
  process.exit(1);
}

const supabaseAdmin = createClient(
  supabaseUrl,
  serviceRoleKey,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  }
);


const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const MARKER = "[RESULT_FILE_NOT_DOWNLOADED]";

async function main(apply = process.argv.includes("--apply")) {
  console.log("RESULT FILE CLEANUP");
  console.log("Mode:", apply ? "apply" : "DRY RUN");

  const { data: orders, error } = await supabaseAdmin
    .from("service_orders")
    .select("id, retailer_id, status, result_files, result_file_path, first_downloaded_at, admin_note");

  if (error) throw error;

  let filesDeleted = 0;
  let ordersCleaned = 0;
  let adminAttention = 0;

  for (const order of orders || []) {
    const status = String(order.status || "").toLowerCase();

    if (!["complete", "completed"].includes(status)) continue;

    const files = Array.isArray(order.result_files)
      ? order.result_files
      : [];

    const paths = [
      ...files
        .map(file => file && file.path)
        .filter(path => typeof path === "string"),
      ...(typeof order.result_file_path === "string"
        ? [order.result_file_path]
        : [])
    ];

    const prefix = String(order.retailer_id || "") + "/results/";

    const safePaths = [...new Set(paths)].filter(path =>
      path.startsWith(prefix) &&
      !path.split("/").includes("..")
    );

    if (safePaths.length === 0) continue;

    if (!order.first_downloaded_at) {
      adminAttention++;

      console.log(
        "ADMIN ATTENTION: Result never downloaded. Order:",
        order.id
      );

      if (apply && !(order.admin_note || "").includes(MARKER)) {
        const note = (order.admin_note || "") +
          "\n" + MARKER +
          " Result file has never been downloaded. Admin attention required.";

        const { error: noteError } = await supabaseAdmin
          .from("service_orders")
          .update({ admin_note: note })
          .eq("id", order.id);

        if (noteError) throw noteError;
      }

      continue;
    }

    const firstDownload = new Date(
      order.first_downloaded_at
    ).getTime();

    if (!Number.isFinite(firstDownload) || firstDownload > Date.now()) {
      console.log("ADMIN ATTENTION: Invalid download date. Order:", order.id);
      adminAttention++;
      continue;
    }

    if (Date.now() - firstDownload < RETENTION_MS) continue;

    console.log(
      "30 DAYS PASSED. Order:",
      order.id,
      "Files:",
      safePaths.length
    );

    if (!apply) {
      console.log("DRY RUN: Would delete files:", safePaths.length, "Order:", order.id);
      continue;
    }

    const { error: deleteError } = await supabaseAdmin.storage
      .from("service-documents")
      .remove(safePaths);

    if (deleteError) throw deleteError;

    const remainingFiles = files.filter(file =>
      !file || !safePaths.includes(file.path || "")
    );

    const remainingLegacyPath =
      order.result_file_path &&
      !safePaths.includes(order.result_file_path)
        ? order.result_file_path
        : null;

    const { error: updateError } = await supabaseAdmin
      .from("service_orders")
      .update({
        result_files: remainingFiles,
        result_file_path: remainingLegacyPath
      })
      .eq("id", order.id);

    if (updateError) throw updateError;

    filesDeleted += safePaths.length;
    ordersCleaned++;
  }

  console.log("--------------------------------");
  console.log("Finished.");
  console.log("Dry run:", !apply);
  console.log("Files deleted:", filesDeleted);
  console.log("Orders cleaned:", ordersCleaned);
  console.log("Orders needing admin attention:", adminAttention);
}

if (require.main === module) {
  main().catch(error => {
    console.error("CLEANUP ERROR:", error);
    process.exit(1);
  });
}

module.exports = main;
