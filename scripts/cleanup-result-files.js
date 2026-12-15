require("dotenv").config();
const { createClient } = require("@supabase/supabase-js");

const supabaseUrl = process.env.SUPABASE_URL;
const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !serviceRoleKey) {
  console.error("ERROR: Supabase environment variables missing.");
  process.exit(1);
}

const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
  auth: {
    autoRefreshToken: false,
    persistSession: false
  }
});

const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const MARKER = "[RESULT_FILE_NOT_DOWNLOADED]";

async function main(apply = process.argv.includes("--apply")) {
  console.log("RESULT FILE CLEANUP - PER FILE");
  console.log("Mode:", apply ? "APPLY" : "DRY RUN");

  const orders = [];
  const pageSize = 500;

  for (let from = 0; ; from += pageSize) {
    const { data: page, error } = await supabaseAdmin
      .from("service_orders")
      .select("id, retailer_id, status, result_files, result_file_path, result_file_name, first_downloaded_at, admin_note")
      .order("id", { ascending: true })
      .range(from, from + pageSize - 1);

    if (error) throw error;

    orders.push(...(page || []));
    console.log("Orders fetched:", orders.length);

    if (!page || page.length < pageSize) break;
  }

  let filesDeleted = 0;
  let ordersCleaned = 0;
  let adminAttention = 0;

  for (const order of orders || []) {
    const status = String(order.status || "").toLowerCase();
    if (!["complete", "completed"].includes(status)) continue;

    const files = Array.isArray(order.result_files)
      ? order.result_files
      : [];

    const candidates = files.map(file => {
      if (
        file &&
        file.path === order.result_file_path &&
        !file.downloaded_at
      ) {
        return {
          ...file,
          downloaded_at: order.first_downloaded_at || null
        };
      }
      return file;
    });

    if (
      typeof order.result_file_path === "string" &&
      !candidates.some(file => file && file.path === order.result_file_path)
    ) {
      candidates.push({
        path: order.result_file_path,
        name: order.result_file_name || "Legacy Result File",
        downloaded_at: order.first_downloaded_at || null
      });
    }

    const prefix = String(order.retailer_id || "") + "/results/";
    const expiredPaths = new Set();
    let needsAttention = false;

    for (const file of candidates) {
      if (!file || typeof file.path !== "string") continue;

      const path = file.path;

      if (
        !path.startsWith(prefix) ||
        path.split("/").includes("..")
      ) {
        console.log("SKIPPED UNSAFE PATH:", order.id, path);
        continue;
      }

      if (!file.downloaded_at) {
        needsAttention = true;
        console.log(
          "ADMIN ATTENTION: Download date missing:",
          order.id,
          file.name || path
        );
        continue;
      }

      const downloadedAt = new Date(file.downloaded_at).getTime();

      if (
        !Number.isFinite(downloadedAt) ||
        downloadedAt > Date.now()
      ) {
        needsAttention = true;
        console.log("ADMIN ATTENTION: Invalid download date:", order.id);
        continue;
      }

      if (Date.now() - downloadedAt >= RETENTION_MS) {
        expiredPaths.add(path);
      }
    }

    if (needsAttention) {
      adminAttention++;

      if (apply && !(order.admin_note || "").includes(MARKER)) {
        const note =
          (order.admin_note || "") +
          "\n" +
          MARKER +
          " Some result files have no valid download date. Admin attention required.";

        const { error: noteError } = await supabaseAdmin
          .from("service_orders")
          .update({ admin_note: note })
          .eq("id", order.id);

        if (noteError) throw noteError;
      }
    }

    // Safety: Never delete any file if this order has an undownloaded or invalid-date file.
    if (needsAttention) continue;

    if (expiredPaths.size === 0) continue;

    const pathsToDelete = [...expiredPaths];

    console.log(
      "30 DAYS PASSED:",
      order.id,
      "Files:",
      pathsToDelete.length
    );

    if (!apply) {
      console.log("DRY RUN: Would delete:", pathsToDelete);
      continue;
    }

    const { error: deleteError } = await supabaseAdmin.storage
      .from("service-documents")
      .remove(pathsToDelete);

    if (deleteError) throw deleteError;

    const remainingFiles = files.filter(
      file => !file || !expiredPaths.has(file.path || "")
    );

    const remainingLegacyPath =
      order.result_file_path &&
      !expiredPaths.has(order.result_file_path)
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

    filesDeleted += pathsToDelete.length;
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
