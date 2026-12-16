import cpp

predicate customAllocCall(FunctionCall call, int sizeIndex) { none() }
predicate customAllocWriteSink(FunctionCall call, int dstIndex, int lenIndex) { none() }
predicate customBoundedCopyCall(FunctionCall call, int dstIndex, int srcIndex, int lenIndex) { none() }
predicate customFixedBufWriteCall(FunctionCall call, int dstIndex, int lenIndex) { none() }
