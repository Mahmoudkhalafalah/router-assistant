package ra
import kotlin.test.*
class JsonTest {
    @Test fun roundTrip() {
        val t = """{"a":[1,2.5,true,null,"x\"\u0041\n"],"b":{"c":""}}"""
        val o = Json.obj(t)
        assertEquals("x\"A\n", (o.a("a")!!)[4]); assertEquals(o, Json.obj(Json.str(o)))
        assertFailsWith<JsonException> { Json.parse("{") }; assertFailsWith<JsonException> { Json.parse("[1,]x") }
        assertEquals("\"\\u003c/script>\"", Json.str("</script>"))
    }
}
