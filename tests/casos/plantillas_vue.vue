<template>
  <article>
    <h1>{{ titulo }}</h1>
    <!-- ruleid: basalto.plantillas.vue-v-html -->
    <div class="cuerpo" v-html="cuerpo"></div>
    <!-- ruleid: basalto.plantillas.vue-v-html -->
    <div v-html='nota'></div>
    <!-- ok: basalto.plantillas.vue-v-html -->
    <div class="cuerpo" v-text="cuerpo"></div>
  </article>
</template>

<script>
export default {
  props: ["titulo", "cuerpo", "nota"],
};
</script>
