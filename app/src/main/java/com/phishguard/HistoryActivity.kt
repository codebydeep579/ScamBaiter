package com.phishguard

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The local log of every link this device checked: URL, verdict, reasons, timestamp, and what the
 * user did about it.
 *
 * Reads from Room as a Flow, so a link checked while this screen is open appears without a
 * refresh — which is also what makes it worth demoing live.
 */
class HistoryActivity : AppCompatActivity() {

    private lateinit var adapter: HistoryAdapter
    private lateinit var emptyView: View

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_history)

        emptyView = findViewById(R.id.txtHistoryEmpty)
        adapter = HistoryAdapter()

        findViewById<RecyclerView>(R.id.listHistory).apply {
            layoutManager = LinearLayoutManager(this@HistoryActivity)
            adapter = this@HistoryActivity.adapter
            setHasFixedSize(true)
        }

        findViewById<Button>(R.id.btnClearHistory).setOnClickListener { confirmClear() }
        findViewById<View>(R.id.btnHistoryClose).setOnClickListener { finish() }

        val repo = HistoryRepository.get(this)

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                repo.stream().collectLatest { rows ->
                    adapter.submitList(rows)
                    emptyView.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                }
            }
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                repo.blockedCount().collectLatest { count ->
                    findViewById<TextView>(R.id.txtHistorySummary).text =
                        resources.getQuantityString(R.plurals.threats_blocked, count, count)
                }
            }
        }
    }

    private fun confirmClear() {
        AlertDialog.Builder(this)
            .setTitle(R.string.clear_history)
            .setMessage(R.string.clear_history_explain)
            .setPositiveButton(R.string.clear) { _, _ ->
                lifecycleScope.launch { HistoryRepository.get(this@HistoryActivity).clear() }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }
}

private class HistoryAdapter : ListAdapter<HistoryEntity, HistoryAdapter.Holder>(DIFF) {

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        val badge: TextView = view.findViewById(R.id.txtHistoryBadge)
        val domain: TextView = view.findViewById(R.id.txtHistoryDomain)
        val url: TextView = view.findViewById(R.id.txtHistoryUrl)
        val meta: TextView = view.findViewById(R.id.txtHistoryMeta)
        val reasons: TextView = view.findViewById(R.id.txtHistoryReasons)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
        Holder(LayoutInflater.from(parent.context).inflate(R.layout.item_history, parent, false))

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val row = getItem(position)
        val context = holder.itemView.context
        val level = RiskLevel.fromRating(row.riskLevel)

        holder.badge.setText(level.labelRes)
        holder.badge.setTextColor(context.getColor(level.colorRes))
        holder.domain.text = row.domain.ifEmpty { context.getString(R.string.unknown_domain) }
        holder.url.text = row.url
        holder.meta.text = context.getString(
            R.string.history_meta,
            TIME_FORMAT.format(Date(row.checkedAt)),
            row.channel.replace('_', ' ').lowercase(),
            row.action.lowercase()
        )

        val reasons = row.reasons.trim()
        holder.reasons.visibility = if (reasons.isEmpty()) View.GONE else View.VISIBLE
        holder.reasons.text = reasons

        holder.itemView.setOnClickListener {
            val expanded = holder.reasons.maxLines > 3
            holder.reasons.maxLines = if (expanded) 3 else Int.MAX_VALUE
        }
    }

    private companion object {
        val TIME_FORMAT = SimpleDateFormat("dd MMM, HH:mm", Locale.getDefault())

        val DIFF = object : DiffUtil.ItemCallback<HistoryEntity>() {
            override fun areItemsTheSame(old: HistoryEntity, new: HistoryEntity) = old.id == new.id
            override fun areContentsTheSame(old: HistoryEntity, new: HistoryEntity) = old == new
        }
    }
}
