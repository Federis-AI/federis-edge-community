package com.federis.edge.examples

import com.federis.edge.*
import com.federis.edge.ai.*

/** Host initializes the governed coordinator and supplies its real local runtime/storage.
 * Inventory access remains under the host's authenticated permission checks. */
suspend fun answerInventoryQuestion(
    edge: FederisEdge,
    audit: AuditStore,
    question: String,
    mayReadInventory: suspend () -> Boolean,
    readInventory: suspend (String) -> String
): String {
    val ai = EdgeAI(edge, Request("", purpose = "inventory", classification = "internal"))
    val lookup = Tool(
        name = "lookup_inventory",
        description = "Read available stock for one inventory item",
        parameters = ObjectSchema(mapOf("item" to ValueType.STRING)),
        handler = ToolHandler { call ->
            val item = (call.arguments.getValue("item") as ToolValue.Text).value
            // Schema validates type; domain rules remain app-specific.
            require(item.length in 1..120)
            readInventory(item)
        }
    )
    return ai.chat(
        prompt = question,
        tools = listOf(lookup),
        authorize = ToolAuthorizer { call, _ -> call.name == "lookup_inventory" && mayReadInventory() },
        audit = audit,
        options = ChatOptions(maxToolCalls = 2)
    ).text
}
